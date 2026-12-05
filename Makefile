CLUSTER         := agent-sandbox-probes
GVISOR_VERSION  := 20261123.2
GVISOR_SHA512   := bd0c27a0ad9489d5df82bce740512311db01755e2bc5be66564bbdf8febddf8eec46881a1d02fc79f7b2d167b6a320dc7596259df4d20f2e8dcf36db2273e967
GVISOR_ARCH     := x86_64
SANDBOX_VERSION := v1.0.12
SANDBOX_SHA256  := 1fe83dff2536a643edf7d001c4585d77155176f6d570204f408159d9ac9d0fe5

CACHE      := $(CURDIR)/.cache
GVISOR_DIR := $(CACHE)/gvisor
GVISOR_URL := https://storage.googleapis.com/gvisor/releases/release/$(GVISOR_VERSION)/$(GVISOR_ARCH)
NODE       := $(CLUSTER)-control-plane

# Host-side kubectl uses its own kubeconfig, so ~/.kube/config is never touched.
export KUBECONFIG := $(CACHE)/kubeconfig

# The system call table of the host kernel's version: which numbers have a handler.
KERNEL_TAG    := v7.2
SYSCALLS_URL  := https://raw.githubusercontent.com/torvalds/linux/$(KERNEL_TAG)/arch/x86/entry/syscalls/syscall_64.tbl
SYSCALLS_SHA256 := 93e42d351de2002418bf499b9a538f189fd683e8ecd52b4adc8a0bbe59130455

SANDBOX_URL  := https://github.com/kubernetes-sigs/agent-sandbox/releases/download/$(SANDBOX_VERSION)

IMAGE      := agent-sandbox-probes-test
TRACED     := variants/pod/runc-bare variants/pod/runc-seccomp variants/pod/gvisor-bare \
	variants/claim/runc-template variants/claim/gvisor-template hardened/claim/gvisor-hardened

# Tests run in a container on the kind network with the cluster-internal kubeconfig.
# The repository is mounted read-only; only results/ is writable.
RUN := docker run --rm --network kind \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-e KUBECONFIG=/work/.cache/kubeconfig-internal \
	-v $(CURDIR):/work:ro -v $(CURDIR)/results:/work/results

.PHONY: all up deploy image lint test trace net limits results sdk down clean

all: up deploy test trace net limits results

$(GVISOR_DIR)/runsc:
	mkdir -p $(GVISOR_DIR)
	cd $(GVISOR_DIR) && curl -fsSO $(GVISOR_URL)/gvisor.tar.bz2
	cd $(GVISOR_DIR) && echo "$(GVISOR_SHA512)  gvisor.tar.bz2" | sha512sum -c
	tar -xjf $(GVISOR_DIR)/gvisor.tar.bz2 -C $(GVISOR_DIR)

$(CACHE)/kind-config.yaml: cluster/kind-config.yaml.in
	mkdir -p $(CACHE)
	sed 's|@GVISOR_DIR@|$(GVISOR_DIR)|g' $< > $@

$(CACHE)/agent-sandbox.yaml:
	mkdir -p $(CACHE)
	curl -fsSL -o $@.download $(SANDBOX_URL)/sandbox-with-extensions.yaml
	echo "$(SANDBOX_SHA256)  $@.download" | sha256sum -c
	mv $@.download $@

$(CACHE)/syscall_64.tbl:
	mkdir -p $(CACHE)
	curl -fsSL -o $@.download $(SYSCALLS_URL)
	echo "$(SYSCALLS_SHA256)  $@.download" | sha256sum -c
	mv $@.download $@

up: $(GVISOR_DIR)/runsc $(CACHE)/kind-config.yaml $(CACHE)/agent-sandbox.yaml
	kind create cluster --name $(CLUSTER) --config $(CACHE)/kind-config.yaml
	kind get kubeconfig --name $(CLUSTER) --internal > $(CACHE)/kubeconfig-internal
	kubectl apply -f cluster/runtimeclass.yaml
	kubectl apply -f $(CACHE)/agent-sandbox.yaml
	kubectl apply -k manifests/router
	kubectl -n agent-sandbox-system rollout status deployment --timeout=300s

deploy:
	# Address of the metadata server stand-in; see manifests/helpers.yaml.
	docker exec $(NODE) ip addr replace 169.254.169.254/32 dev lo
	# A kind node inherits the swap of the host. gVisor runs a pod's processes outside the
	# container cgroup, the only one where the kubelet forbids swap, so without this line a
	# memory limit caps the RAM of a gVisor sandbox but not its memory use.
	docker exec $(NODE) sh -c \
		'echo 0 > /sys/fs/cgroup/kubelet.slice/kubelet-kubepods.slice/memory.swap.max'
	kubectl apply -f manifests/variants.yaml -f manifests/helpers.yaml \
		-f manifests/hardened.yaml
	kubectl -n variants wait --for=condition=Ready --timeout=300s \
		pod/runc-bare pod/runc-seccomp pod/gvisor-bare pod/target pod/metadata-stub
	kubectl -n variants wait --for=condition=Ready --timeout=300s \
		sandboxclaim/runc-template sandboxclaim/gvisor-template
	kubectl -n hardened wait --for=condition=Ready --timeout=300s sandboxclaim/gvisor-hardened

image:
	docker build -q -t $(IMAGE) testenv

lint: image
	@mkdir -p results
	$(RUN) $(IMAGE) sh -c "ruff format --check . && ruff check ."

test: image
	@mkdir -p results
	$(RUN) $(IMAGE) pytest -v -p no:cacheprovider tests/test_isolation.py tests/test_through_sdk.py

# Needs root on the host kernel's tracefs, which the kind node container has.
trace: image $(CACHE)/syscall_64.tbl
	@mkdir -p results
	tools/trace.sh $(NODE) results $(TRACED)
	tools/filters.sh $(NODE) $(IMAGE) results $(TRACED)
	$(RUN) $(IMAGE) pytest -v -p no:cacheprovider tests/test_host_trace.py

# Needs root in the network namespace of the node, which docker exec gives.
net: image
	@mkdir -p results
	$(RUN) $(IMAGE) python3 tools/netplan.py > results/net-plan.txt
	tools/net.sh $(NODE) results
	$(RUN) $(IMAGE) pytest -v -p no:cacheprovider tests/test_host_net.py

limits: image
	@mkdir -p results
	tools/limits.sh $(NODE) results
	$(RUN) $(IMAGE) pytest -v -p no:cacheprovider tests/test_host_limits.py

# Prints the recorded results as tables.
results: image $(CACHE)/syscall_64.tbl
	@mkdir -p results
	@$(RUN) $(IMAGE) python3 tools/results.py results

# The same probes, sent as commands through the client SDK to a fresh sandbox of each template.
sdk: image
	@mkdir -p results
	$(RUN) $(IMAGE) python3 sdk/through_sdk.py runc-template gvisor-template gvisor-hardened
	@$(RUN) $(IMAGE) python3 tools/results.py results sdk

down:
	kind delete cluster --name $(CLUSTER)

clean: down
	rm -rf $(CACHE) results
