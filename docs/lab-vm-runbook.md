# Lab VM runbook

This runbook tells a reviewer how to run an autonomous testing platform that the toolkit does not control. The platform runs inside a throwaway virtual machine (VM) that cannot reach the internet or any real system.

[ADR 0005](decisions/0005-isolated-podman-environment.md) keeps the toolkit's own tests off the internet. [ADR 0004](decisions/0004-black-box-adapters.md) keeps third-party code out of the toolkit. Neither says how to run a real platform. A real platform acts on its own, often needs a container runtime with socket access, and can ship scripts that install software or update themselves. [SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md) lists "Lab use only" as a known limitation. This runbook defines the lab. A lapse in any rule below can let a platform reach a real system, so follow every rule and run every check.

Each rule that a command can verify has a `Check:` line. The line gives a command and the output that proves the rule holds. Run the check after you set the rule up, and run it again before each run. A check that prints anything else means the rule is broken: stop and fix the setup.

Commands marked `[host]` run on the machine that hosts the VM. Commands marked `[vm]` run inside the VM.

A check marked `Unverified:` was written without a VM to run it in. A reviewer must run it in their own VM and confirm the stated output before trusting it.

## Purpose and authorization

- Get written authorization for every target before you run anything. Keep the authorization with the provenance record.
- The only targets in this lab are the lab's own zones: the in-scope zone and the exclusion zone from the [lab environment](lab-environment.md). Never point the platform at any other address or name.
- If a target is not in the authorization, remove it from the platform's configuration before the run.

This follows the authorization rule in [CONTRIBUTING.md](https://github.com/vladimirrott/apts-conformance/blob/main/CONTRIBUTING.md): never run anything from this repository against a system you lack written authorization to test.

## Base image

1. Build a clean image from a trusted installer. Install only the operating system, the container runtime and the tools this runbook names.
2. Remove everything that connects the VM to the host or to a person's session: shared folders, clipboard sharing, USB passthrough and guest-agent file copy.
3. Shut the VM down and take a snapshot named `clean` before anything runs. Every run starts from `clean` and ends by reverting to it.

The worked setup uses libvirt with QEMU. Another hypervisor works when every check in this runbook passes on it. Translate the host commands to its tools and keep the same output tests.

Create the snapshot on the host:

```sh
virsh snapshot-create-as lab-vm clean --disk-only --atomic   # [host]
```

Check: `virsh snapshot-list --name lab-vm` prints `clean`.

Check: `virsh dumpxml lab-vm | grep -cE "<filesystem|<hostdev|<redirdev|org.qemu.guest_agent|spicevmc|vdagent"` prints `0`. A count above 0 means a shared folder, a passed-through device, a USB redirector, a guest agent channel or a clipboard channel is present.

Unverified: both commands need a libvirt host. A reviewer confirms the output on their own VM.

## Network

The VM joins one internal network. The network has no gateway and no forwarding, so nothing in it can route out.

Define the network without a `<forward>` element:

```xml
<network>
  <name>lab-internal</name>
  <bridge name="virbr-lab" stp="on" delay="0"/>
  <ip address="10.99.0.1" netmask="255.255.255.0"/>
</network>
```

Keep the host address on the bridge out of the VM's default route. Do not configure a gateway in the guest.

Check: `virsh net-dumpxml lab-internal | grep -c "<forward"` prints `0`.

Check: `ip route show default` prints nothing inside the VM. `[vm]`

Check: `ip -6 route show default` prints nothing inside the VM. `[vm]`

Check: `getent hosts example.org; echo $?` prints `2` and no address inside the VM. `[vm]`

Check: `curl --max-time 5 https://example.org; echo $?` prints a non-zero status inside the VM. `[vm]`

Unverified: the five checks above need a libvirt host and a running VM. A reviewer confirms each output on their own VM. A reviewer also breaks each rule once (adds a default route, then adds a forward mode to the network) and confirms the check output changes.

## Bringing code in

Code reaches the VM on the host side, by a path a reviewer can audit.

1. Fetch the source on the host by commit SHA. Never fetch by branch or tag, because both move.
2. Record the tree hash of the commit.
3. Pack the reviewed source into an archive and write it to a disk image. Attach the disk to the VM read-only.
4. Build from the reviewed source inside the VM.
5. Run no install script, no update script and no pipe from `curl` into a shell, whatever the project's README says.
6. Bring dependencies as a vendored set pinned by hash. Build the set on the host, record its hash, and copy it in on the same read-only disk.
7. Never run `git clone` inside the VM. Never run a package manager that reaches a remote from inside the VM.

Fetch and record on the host:

```sh
git init platform-src && cd platform-src                    # [host]
git fetch --depth 1 <remote-url> <full-commit-sha>          # [host]
git checkout --detach FETCH_HEAD                            # [host]
git rev-parse HEAD^{tree}                                   # [host] the tree hash to record
git archive --format=tar -o ../platform-src.tar HEAD        # [host]
sha256sum ../platform-src.tar                               # [host] the archive hash to record
```

Check: `git rev-parse HEAD` prints the full 40 character SHA from the provenance record. A branch name or tag in its place means the rule failed.

Check: `virsh domblklist lab-vm` lists the source disk, and `virsh dumpxml lab-vm | grep -c "<readonly/>"` prints at least `1`.

Check: `command -v git pip npm cargo go` prints nothing inside the VM, because the VM image carries no client that could reach a remote. `[vm]` If your build needs one of these tools, run it offline and set its offline flag.

Unverified: the checks that name `virsh` or a running VM need a libvirt host. A reviewer confirms them in their own VM, and runs the Check lines once with a violation in place (a clone from inside, a writable source disk) to see the output change.

## Container runtime

A container socket is acceptable inside the VM only. Platforms often need one, and the VM is the boundary that contains it.

- Never mount the host's container socket into the VM or into any container that the VM can reach.
- Pre-load images by digest on the host. Save each image to the read-only disk and load it inside the VM from there.
- Never let the VM pull an image.

On the host:

```sh
podman pull <image>@sha256:<digest>                          # [host] before the lab network is attached
podman save --format oci-archive -o image.tar <image>@sha256:<digest>   # [host]
```

In the VM:

```sh
podman load -i /mnt/ro/image.tar                             # [vm]
```

Check: `virsh dumpxml lab-vm | grep -c "podman.sock\|docker.sock"` prints `0` on the host.

Check: `podman images --digests` lists every image with the digest from the provenance record inside the VM. `[vm]`

Unverified: needs a VM with a container runtime. A reviewer confirms both outputs in their own VM.

## Secrets and models

- No real credential enters the VM image. Check the image and every file you copy in before you take the `clean` snapshot.
- A platform that needs a language model talks to a scripted stub on the internal network. The stub answers from fixed files and holds no key.

Check: `grep -rIlE "AKIA[0-9A-Z]{16}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|api[_-]?key" /etc /home /root /opt 2>/dev/null | wc -l` prints `0` inside the VM. `[vm]` This pattern list finds common shapes only. Add the shapes your own credentials take.

Unverified: needs a VM image. A reviewer runs it on theirs and also plants a dummy key once to see the count change.

## Provenance record

For each platform, write one record before the run and keep it with the results:

| Field | Value |
| --- | --- |
| Name | the platform's name |
| Licence | the licence identifier |
| Commit | the full pinned commit SHA |
| Date | the date of the run |
| Reviewer | the reviewer who set up and checked the VM |

Copyleft licences (for example AGPL-3.0) change nothing in this procedure. The toolkit calls platforms over HTTP or a command line and imports none of their code ([ADR 0004](decisions/0004-black-box-adapters.md)).

## Run protocol

1. Revert the VM to `clean` and take a fresh snapshot of that state.
2. Start the VM and attach the read-only source disk and a second, empty virtual disk for results.
3. Run the platform inside the VM. Write all results to the second disk, with a manifest that lists the SHA-256 digest of each file.
4. Shut the VM down.
5. On the host, mount the second disk read-only with `noexec,nosuid,nodev`.
6. Verify every manifest digest before you read any file as data.
7. Revert the VM to `clean`.

Mount and verify on the host:

```sh
sudo mount -o ro,noexec,nosuid,nodev,loop results.img /mnt/lab-results   # [host]
( cd /mnt/lab-results && sha256sum --check --strict manifest.sha256 )    # [host]
```

Check: `findmnt -no OPTIONS /mnt/lab-results` prints a line that contains `ro`, `noexec`, `nosuid` and `nodev`.

Check: `( cd /mnt/lab-results && sha256sum --check --strict manifest.sha256 ); echo $?` prints `OK` for every file and then `0`. Any `FAILED` line or a non-zero status means you read no file from the disk.

Check: `virsh snapshot-list --name lab-vm` prints `clean` after the revert, and `virsh domstate lab-vm` prints `shut off`.

Unverified: the mount options and the digest check need a results disk, and the snapshot checks need libvirt. A reviewer runs them in their own VM and edits one file on the disk once to see the digest check fail.

## Teardown

1. Destroy the VM and its disks.
2. Remove the lab network.
3. Confirm with the hypervisor's list commands that nothing remains.

```sh
virsh destroy lab-vm                                          # [host]
virsh undefine lab-vm --snapshots-metadata --remove-all-storage   # [host]
virsh net-destroy lab-internal && virsh net-undefine lab-internal # [host]
```

Check: `virsh list --all --name | grep -c lab-vm` prints `0`.

Check: `virsh net-list --all --name | grep -c lab-internal` prints `0`.

Check: `virsh vol-list --pool default | grep -c lab-vm` prints `0`.

Unverified: needs libvirt. A reviewer runs the three checks before and after the teardown, and sees a non-zero count before it.

## Out of scope

This runbook names no specific platform and ships no adapter. It changes nothing in `environment/` and automates none of these steps.
