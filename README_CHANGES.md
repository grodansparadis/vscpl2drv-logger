# Changes in vscpl2drv-logger

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

## v15.2.2 - 2026-12-23

- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org
- Replaced the external README logo with a locally included, attributed VSCP logo.
- Fix: a log file that cannot be opened no longer stops the driver: it is reported, and the driver logs without it. The log file is only opened when file logging is enabled.
- Fix: debug and trace messages reach the log when its level asks for them (the logger itself held them back at info).

## v15.2.0 - 2026-12-01

- Build against vscp v26.12.1.3 (was d75d4f5c6)
- The Linux packages are built on Ubuntu 22.04, so they install and load on Debian 12 and Ubuntu 22.04/24.04 (built on ubuntu-latest the driver needed glibc 2.38), and the .deb depends on the runtime libraries the driver needs (it depended on libexpat-dev and libssl-dev)
- Build the VSCP helper logging sources (vscphelperlogging.cpp and the forwarder), which vscphelper.cpp needs since the latest vscp
- Build against the latest vscp master (d75d4f5c6)
- Man page vscpl2drv-logger(1) describes the driver and its configuration file. It is converted from man/vscpl2drv-logger.1.md with pandoc when the driver is built and installed in share/man/man1; old man page scripts and generated files are removed
- Fix the CI checksum step: readable SHA256SUMS files, bash 3.2 on macOS, and jobs that run in a subfolder
- Replace the third-party git submodules (vscp, spdlog, json, Mustache, maddy, crypto-algorithms) with CMake FetchContent (same pinned commits)
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- CI writes a SHA256SUMS-<artifact> checksum file into every uploaded build artifact
- Changed to cmake (e20ff86)
- Changed driver model (48dea43)
- Updated repository intro picture (632bf59)
- Updated main readme (0fafd1a)
- Added missing files to docs (5cb9332)

## v15.1.0 - 2025-11-12

- Updated install script so license is displayed (f979a8e)
- Updated docs (40460c2)
- Console and file logger now can have different log levels (163b91e)
- Added preset file (9842b53)
- Fixed build scripts (a48c0fc)
- Fixed windows build (762f879)
- Fixed cross compile semaphore issue (ca0ec64)
- Rearranged logger obj code (91e617f)
- Fixed windows/linux includes files issues (9520b11)
- Fixed linux only compiler flags (d912f93)
- Updated github action files to later valid code (08e4345)
- Added new doc sceleton (bae2630)
- Updated project to new model (2c03a73)
- Fixed logger consoleLogPattern (cae3029)
- Added abh compile flags (681df7d)
- spdlog and json lib is now submodules (1c2bfd8)
- Updated dependencies (d289163)
