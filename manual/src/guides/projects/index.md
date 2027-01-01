---
type: overview
area: projects
---

# Projects and configuration

The guides answer one task each, for a reader who knows what they want to
do: each says what you need before you begin, the steps, how to check the
result, and where to read on. Every configuration a guide shows is checked
by `atomos validate` in atomos's own tests, and every transcript of a
command and its output is run there or on a test machine.

A project is where every task starts: a directory with a project file that
says what its machines share, and a file for each machine. These pages
make one, and answer what `atomos validate` asks of it:

| Page | What it shows |
| --- | --- |
| [Create a project and add machines](create-a-project.md) | how to make a project, say what its machines share, describe each machine and write the choices atomos asks for |
| [Acknowledge a warning](acknowledge-a-warning.md) | how to answer a warning that holds the build: mend it, or accept it with a reason and a last day |

## The guides by task

| Task | Area | Pages |
| --- | --- | --- |
| Give people access | [Users and access](../users/index.md) | [Add users and SSH keys](../users/add-users-and-ssh-keys.md), [Manage administrators and the recovery key](../users/manage-administrators.md) |
| Answer a lost or stolen device | Secrets and keys | [A lost or stolen device](../secrets/a-lost-or-stolen-device.md) |
| Connect machines | [Networking](../networking/index.md) | [Define networks and VLANs](../networking/define-networks-and-vlans.md) |
| Run and reach a service | [Services](../services/index.md) | [Choose where a program of your own runs](../services/choose-where-a-program-runs.md), [Expose a service](../services/expose-a-service.md), [Run a kiosk](../services/run-a-kiosk.md), [Observing a workload](../services/observe-a-workload.md) |
| Build images | Building | [Manage the build cache](../building/manage-the-build-cache.md), [Add a module](../building/add-a-module.md), [Troubleshoot a build](../building/troubleshoot-a-build.md), [Give accounts their subordinate ids](../building/give-accounts-subordinate-ids.md) |
| Work on programs of your own | [Developing](../environments/index.md) | [Debug a program](../environments/debug-a-program.md) |
| Test a machine | Testing | [Write tests of your own](../testing/write-tests-of-your-own.md), [Test your project](../testing/test-your-project.md), [Work on a project as an agent](../testing/work-as-an-agent.md) |
| Install atomos | Releases | [Verify a release](../../releases/verify-a-release.md) |

The sidebar lists every guide.
