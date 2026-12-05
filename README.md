# agent-sandbox-probes

Measurement of what a process in a Kubernetes pod can reach, in six pod
configurations used to run commands of an AI agent.

## Purpose

An agent that executes shell commands can execute a command its operator
did not intend. This repository measures what such a command can reach:

1. system calls of the host kernel,
2. network destinations inside and outside the cluster,
3. CPU and memory of the node.

Two factors are varied independently:

- **Container runtime:** runc or gVisor.
- **Pod definition:** a plain pod, or a sandbox that agent-sandbox creates
  from a template.

agent-sandbox does not select the runtime. A template names the runtime, and
a template that names none runs on runc.

## Terms

- **runc:** the default container runtime. Containers share the kernel of
  the host and call it directly.
- **gVisor:** a container runtime with its own kernel, the Sentry, between
  the container and the host. The Sentry intercepts and answers the system
  calls of the pod. The host kernel serves the processes of gVisor.
  gVisor intercepts system calls with one of several mechanisms, called
  platforms. The measurements use systrap, the default.
- **seccomp:** a kernel mechanism that filters the system calls a process
  may make. `RuntimeDefault` is the filter shipped with containerd.
- **agent-sandbox:** a Kubernetes project for running agent workloads. A
  template defines the pod and the network policy of a sandbox. A warm pool
  holds sandboxes started in advance. The router is the HTTP proxy through
  which a client sends commands to a sandbox.
- **Pod code:** the programs that run in the containers of a pod, as
  opposed to the processes of the runtime. An agent command is pod code. In
  the measurements the pod code is the probe.
- **cgroup:** the kernel mechanism that accounts for and limits the CPU and
  memory of a group of processes.
- **nftables:** the packet filter of the Linux kernel. Used here only to
  count packets.

## Variants

| Variant | Runtime | Pod definition |
|---|---|---|
| `runc-bare` | runc | plain pod, Kubernetes defaults |
| `runc-seccomp` | runc | plain pod, `RuntimeDefault` seccomp profile |
| `gvisor-bare` | gVisor | plain pod, Kubernetes defaults |
| `runc-template` | runc | agent-sandbox template, its defaults |
| `gvisor-template` | gVisor | agent-sandbox template, its defaults |
| `gvisor-hardened` | gVisor | agent-sandbox template with an egress allowlist and resource limits, in a namespace with an admission policy |

All six pods run the same image, `python-runtime-sandbox` of agent-sandbox,
and the same process, its command server. A difference between two variants
therefore cannot come from the C library or from the program in the pod.
The three template variants are sandboxes that a client can use through the
agent-sandbox SDK.

## Method

1. **Probes run in the pod.** They attempt system calls, connections to
   destinations inside and outside the cluster, and use of CPU and memory
   beyond the limits.
2. **Three groups of results are confirmed on the host.** System calls: a
   trace of the host kernel. Connections: packet counters on the node.
   Resource use: the cgroup of the pod. Two values in these groups are
   reported by the pod: that the sweep of system
   calls ran in a gVisor pod, and the amount of memory a process wrote.
3. **The remaining probes rely on the output of the pod:** kernel identity,
   service account token, visible memory and CPU count.
4. **Probes are sent by two routes.** The first is `kubectl exec`. The
   second is the agent-sandbox client SDK and the router, to a new sandbox
   of each template. The second route carries the probes that need no
   observer on the host. A test requires both routes to return the same
   value in every field except the boot id, which gVisor generates for
   each sandbox.
5. **No language model is used.** The result of a probe does not depend on
   who chose the command.

| Probe | Action in the pod | Evidence |
|---|---|---|
| Kernel identity | reads kernel release, kernel log, boot id, mount table | output of the pod, compared with the node |
| Host kernel entry | attempts every system call number from 0 to 511, each marked in its sixth argument | trace of system call entry and exit on the host, limited to the threads of the pod |
| Limit on system calls | runs a busy loop that identifies its thread on the host | seccomp filters and Syscall User Dispatch state, read from the host with `ptrace` |
| Service account token | checks the token path | output of the pod |
| Network reach | connects to the API server, a pod, another sandbox, the kubelet, a metadata server stand-in, the internet, the allowed destination; resolves a cluster service name with the resolver configured in the pod | packet counters in nftables on the node: sent, passed, answered |
| Resource limits | runs three busy loops and writes 400 MiB | `cpu.stat`, `memory.events`, `memory.swap.peak` of the pod's cgroup on the host |
| Admission policy | not run in a pod: the test asks the API server to create a pod without the gVisor runtime class in the namespace of the hardened variant | the API server rejects the request |

## Results

| Variant | Pod system calls that entered the host kernel | Cluster: API server, pods, kubelet, metadata | Service account token | Internet | Resource limits |
|---|---|---|---|---|---|
| `runc-bare` | 368 of 368 | reachable | present | open | none |
| `runc-seccomp` | 309 of 368 | reachable | present | open | none |
| `gvisor-bare` | 0 of 368 | reachable | present | open | none |
| `runc-template` | 368 of 368 | blocked | absent | open | none |
| `gvisor-template` | 0 of 368 | blocked | absent | open | none |
| `gvisor-hardened` | 0 of 368 | blocked | absent | one allowed address | 1 CPU, 256 MiB |

256 MiB: enforced only with swap disabled for pods.

Findings:

1. **The runtime and the template protect different things.** The runtime
   determines which kernel answers pod code. It does not change what the
   pod reaches on the network. The default network policy of a template
   blocks the private address ranges, which contain the cluster network
   here, on either runtime.
2. **The defaults of a template leave three things open:** the public
   internet, resource use and the choice of runtime. A template without
   `runtimeClassName` is accepted and runs on runc.
3. **The hardened variant closes the three:**
   - Egress allowlist: only the allowed address answers.
   - Admission policy: a pod without the gVisor runtime class is rejected.
   - CPU limit of 1 CPU: 1.00 core used; 3.01 without a limit.
4. **A memory limit does not stop a gVisor pod on a node with swap:**
   - gVisor pod, limit 256 MiB: wrote 400 MiB using swap, not stopped.
   - runc pod, same limit: stopped at 215 MiB.
   - gVisor pod after swap is forbidden for pods on the node: stopped at
     187 MiB. gVisor itself uses part of the limit, so the write is stopped
     earlier than on runc.
5. **One call outside those admitted by the `RuntimeDefault` filter was
   recorded: `uprobe`.** The filter admits 308 calls; 309 entered the host
   kernel. The kernel does not apply seccomp filters to `uprobe`: function
   `seccomp_uprobe_exception`, `kernel/seccomp.c`. The call is then
   rejected by its handler, because it does not come from code that the
   kernel placed in the process: `arch/x86/kernel/uprobes.c`.

## Host kernel entry

Question: which system calls of the host kernel can pod code invoke
itself?

- **Reference.** The system call table of Linux 7.2, the kernel version of
  the host, assigns a handler to 368 numbers on the 64-bit entry point.
- **Measurement 1, attempt.** The pod attempts every number from 0 to 511,
  each in a separate process, and repeats the whole sweep once. Every
  attempt carries a fixed marker value in its sixth argument. The host
  traces system call entry for all threads of the pod during both sweeps.
  Only entries that carry the marker are counted. These are calls made by
  the probe, and not by the runtime or by another program in the pod.
- **Measurement 2, limit.** Two kernel settings of the thread that runs
  pod code are read from the host:
  - Seccomp filter: the system calls that the thread may make.
  - Syscall User Dispatch: when on, the kernel does not execute a system
    call of the thread and passes it to gVisor instead.

| System calls | runc, no profile | runc, `RuntimeDefault` | gVisor |
|---|---|---|---|
| Entered the host kernel | 368 of 368 | 309 of 368 | 0 of 368 |
| Admitted by the seccomp filter | no filter | 308 of 368 | 3 of 368 |
| Syscall User Dispatch | off | off | on |

- **runc, no profile.** Control of the method: all 512 attempts appear in
  the trace. The host kernel answered "function not implemented" to each of
  the 144 numbers without a handler in the table, and to two numbers with a
  handler. `sysfs` is not built into the kernel of the host
  (`CONFIG_SYSFS_SYSCALL` is not set). `quotactl_fd` returns this answer
  itself for the arguments of the probe.
- **runc, `RuntimeDefault`.** The trace contains the 312 numbers that the
  filter admits, of which 308 have a handler, and one number that it does
  not admit, `uprobe`. The kernel does not apply seccomp filters to
  `uprobe` (`seccomp_uprobe_exception` in `kernel/seccomp.c`).
- **gVisor.** No attempt appears in the trace of the host. Syscall User
  Dispatch hands every system call of pod code to the Sentry before the
  host kernel filters or executes it. The seccomp filter is a second
  barrier: it admits three calls, and only from the code of gVisor itself.

### Calls of gVisor itself

Two kinds of code run in a gVisor sandbox: pod code and the processes of
gVisor. The table above counts calls of the first kind. The
host kernel is called by the second kind.

- **Limit.** The number of system calls that the seccomp filter of each
  gVisor process admits, read from the host.
- **Observation.** The trace shows the calls that all threads of the
  sandbox made during each of the two sweeps.

| Threads of gVisor | Calls that their filter admits |
|---|---|
| Sentry | 90 of 368 |
| Gofer (file access) | 49 of 368 |
| `runsc-fd-parking` | no filter |

| Sweep | Distinct calls made by all threads of the sandbox |
|---|---|
| First | 41 or 43 |
| Second | 32 |

- **First sweep.** gVisor starts the processes in which pod code runs. The
  additional calls create processes and threads, install seccomp filters
  and turn on Syscall User Dispatch. All calls are within the filters of
  the threads of gVisor. The count is 43 when gVisor
  starts one more thread of its own during the sweep, which adds
  `rt_sigprocmask` and `gettid`, and 41 otherwise.
- **Second sweep.** The 32 calls are within the limit of the Sentry, and
  the set is the same in the three gVisor variants.

In some runs the processes of gVisor make up to five further calls in the
second sweep, so the number is then higher than 32. Each of these calls has a known cause. The
test checks a condition that accompanies the cause and fails if a call
appears without it:

- `rt_sigprocmask`, `clone`, `sigaltstack`, `gettid`. Cause: gVisor starts
  an additional thread. Condition: the number of threads of the sandbox,
  counted on the host, is higher after the sweep than before it.
- `prctl`. Cause: the Go runtime of a gVisor process names a region of its
  heap.
  Condition: the argument of every such call is `PR_SET_VMA`, the option
  used for that purpose.

## Network

Fate of the packets of each connection attempt, counted on the node.
"answered": a reply came back. "dropped": the node discarded the packet.

| Variant | API server | DNS | Pod | Other sandbox | Kubelet | Metadata | Internet | Allowed destination |
|---|---|---|---|---|---|---|---|---|
| `runc-bare` | answered | answered | answered | dropped | answered | answered | answered | answered |
| `runc-seccomp` | answered | answered | answered | dropped | answered | answered | answered | answered |
| `gvisor-bare` | answered | answered | answered | dropped | answered | answered | answered | answered |
| `runc-template` | dropped | answered | dropped | dropped | dropped | dropped | answered | answered |
| `gvisor-template` | dropped | answered | dropped | dropped | dropped | dropped | answered | answered |
| `gvisor-hardened` | dropped | dropped | dropped | dropped | dropped | dropped | dropped | answered |

- **DNS.**

  | Pods | DNS server asked | Result |
  |---|---|---|
  | without a template | DNS of the cluster | answered |
  | from a template, default settings | public DNS servers | answered; the queries leave the cluster |
  | `gvisor-hardened` | DNS of the cluster | dropped: not on the egress allowlist |

- **Other sandbox.** Among pods, a sandbox accepts connections from the router only, so
  the attempt is dropped from every variant. Control: the same sandbox
  answers a request from the node.
- **Admission policy.** The API server rejects a pod without the gVisor
  runtime class in the namespace of the hardened variant.

## Memory limits and swap

Kubernetes forbids swap in the cgroup of the container (`memory.swap.max`
set to 0). A gVisor sandbox runs its processes in the cgroup of the sandbox
(`pause`) instead, where swap is allowed. On a node with swap, its memory
above the limit moves to swap and the pod is not stopped. A kind node inherits
the swap of its host, so the cluster of this repository has swap.

Measurement: a process in a pod with a limit of 256 MiB writes 400 MiB to
memory while pods on the node may swap. The cgroup of the pod on the host
records the outcome. The amount written is reported by the pod.

| Pod with a limit of 256 MiB | Written | Out-of-memory kills | Swap used |
|---|---|---|---|
| gVisor sandbox (hardened template) | 400 MiB | 0 | over 144 MiB |
| runc pod (same image, same limit) | 215 MiB | 3 | under 1 MiB |

Read from the cgroups on the host: the process of a runc pod runs in the
cgroup of the container. All processes of a gVisor sandbox run in the cgroup
of the sandbox (`pause`); the cgroup of the container is empty.

The issue is known:
[gvisor/gvisor#15756](https://github.com/gvisor/gvisor/issues/15756).
[kubernetes/kubernetes#144404](https://github.com/kubernetes/kubernetes/issues/144404)
reports the same cause for Kata Containers.

`make deploy` therefore forbids swap for all pods on the node. With that
setting the same write in the gVisor sandbox is stopped after 187 MiB by
one out-of-memory kill, and no swap is used. All other results in this
document are measured with that setting.

The table shows one run. `make limits` runs the case with swap only if the
host has at least 300 MiB of free swap; otherwise it skips it.

## Probes through the SDK

`sdk/through_sdk.py` takes the route of a client of agent-sandbox:

1. It requests a new sandbox from the warm pool of a template.
2. It writes the probe script to the sandbox and runs it. Both are
   commands sent through the router.
3. Every request carries a Kubernetes token whose audience is the router.

`make sdk` does this for the three template variants. Result: the probe
runs in each, and every field of its output equals the field obtained
through `kubectl exec` in the same variant, except the boot id.

## Reproduction

Requirements: Linux x86_64 with cgroup v2, Docker, kind, kubectl, make, git,
curl, tar, bzip2, GNU coreutils, awk, sed, find.

`make trace` starts a container on the host with the capabilities
`SYS_PTRACE` and `SYS_ADMIN` and without a seccomp profile. It attaches to
the threads of the probed pods to read their filters.

Outbound access to three public addresses is required:

- `1.1.1.1`: the destination of the probe "internet".
- `1.0.0.1`: the destination on the egress allowlist of the hardened
  variant.
- `8.8.8.8` and `1.1.1.1`: the DNS resolvers that an agent-sandbox template
  configures by default.

```sh
make all       # cluster, deployment, all probes, tables of results
make sdk       # the probes through the SDK, per template
make results   # print the tables of results again
make down      # delete the cluster
```

The measurements are written to `results/`. `make results` prints them as
the tables from which the numbers in this document are taken.

The tests and the linter run in a container. The observers (`tools/*.sh`)
run on the host and change its state for the time of a measurement:

- `make trace` creates a trace instance in the host kernel with a buffer of
  64 MiB per CPU and removes it afterwards.
- `make net` adds an nftables table with counters to the node and removes
  it afterwards.
- `make limits` allows swap for all pods on the node during two cases,
  which moves memory of the pod to the swap of the host, and then restores the
  previous setting.

## Components

- **Cluster:** kind with the node image `kindest/node:v1.37.0` (Kubernetes
  1.37.0, containerd 2.3.4). gVisor `20261123.2` is mounted into the node
  and registered as a `RuntimeClass`. The results in this document were
  recorded with kind `v0.33.0` on a host kernel 7.2.
- **agent-sandbox `v1.0.12`:** controller, extensions and router.
- **Router configuration.** As released, the router accepts requests from
  every pod without a credential. Here it runs in its token review mode,
  which requires a token issued for the router, and its `NetworkPolicy`
  admits no pod on the request port. The router
  [documentation](https://github.com/kubernetes-sigs/agent-sandbox/blob/v1.0.12/sandbox-router/deploy/README.md)
  lists the tightening of that policy among the changes to make before
  production. The SDK client presents such a token and connects through the
  API server. A test confirms that the router refuses a request without a
  token.
- **Pinning:** downloads, including the system call table, are verified
  against checksums in the `Makefile` and in `testenv/Dockerfile`. The
  router manifests are pinned by commit. The images of the node, the probed
  pods, the router and the test container are pinned by digest. Python
  packages are pinned by hash. The controller image is referenced by tag
  inside the checksummed manifest.
- **Probes:** `probes/probe.py`, standard library only.
- **Observers:** `tools/trace.sh`, `tools/filters.sh`, `tools/net.sh`,
  `tools/limits.sh`.

## Limitations

- The probes measure what is reachable. They do not test whether gVisor can
  be escaped.
- The results apply to the listed versions on one kind node. The reference
  for system calls is the table of Linux 7.2, and the expected results are
  those of that kernel. `make trace` fails on a kernel that implements a
  number to which the table assigns no handler, and on a kernel without the
  `uprobe` exemption.
- The sweep covers the 64-bit entry point of the kernel. The
  `RuntimeDefault` filter also admits 363 numbers of the 32-bit entry point
  and 308 numbers of the x32 entry point. These are not attempted. The
  filters of gVisor admit none of them.
- The number of system calls does not measure the amount of kernel code
  reachable through them. A call that reaches a handler can still be
  refused by the handler.
- "Hardened" denotes three measures: an egress allowlist, CPU and memory
  limits, and a mandatory runtime class. The variant sets no
  `securityContext` and no limit on processes or storage. The admission
  policy checks the runtime class only. "Resource limits" in the results denotes
  CPU and memory.
- The hardened variant is a measurement configuration, not a usable one. It
  allows one IP address and no DNS. A `NetworkPolicy` cannot allow a
  destination by name.
- The network probes use IPv4. The IPv6 rules of the default network policy
  are not probed.
- The default network policy of a template blocks egress to `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16` and `169.254.0.0/16`. A cluster whose
  nodes or API server have public addresses gives different results.
- A sandbox does not protect what the agent receives on purpose. Files in
  the working directory and credentials passed to the agent are available
  to every command in every variant.
- The router authenticates the caller. It does not decide which sandbox a
  caller may use. Its mode for tokens bound to one sandbox is not deployed.
- The network results require a CNI that enforces `NetworkPolicy`.
- The metadata server is a stand-in on the node. kind provides none.

## License

MIT, see [LICENSE](LICENSE).
