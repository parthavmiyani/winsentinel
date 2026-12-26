# Security

## Reporting a problem

Please report a security hole in WinSentinel privately: on the GitHub page of this project, open **Security** and choose
**Report a vulnerability**. Don't open a public issue for it.

Most useful are holes in the parts that handle hostile input or run with high rights: the service, the installer, the
event decoder, the removal of secrets, and anything that lets collected text act as more than text. Say what you did, what
happened, and which version of Windows you use. Please don't attach a full report of your PC, because it describes the PC
in detail.

A way to hide from a rule is not a security hole. Please open a normal issue for it, or a pull request that adds it to
[docs/DETECTIONS.md](docs/DETECTIONS.md).

## What to expect

WinSentinel is a young project without a commercial team. Only the newest version gets fixes. Known limits and open risks are listed
in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
