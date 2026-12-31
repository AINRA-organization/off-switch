<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Security

Please don't open a public issue for a security fault. Write to info@ainra.org, or open a private advisory on GitHub
under "Security" in this repository. A short way to repeat the fault helps us most.

What we most want to hear about:

- an agent that has the plugin acts although the newest file says "off", or can't be read for more than five minutes
- a file that the owner didn't sign counts as an "on", or an old "on" undoes an "off"
- the key leaves `~/.off-switch`, or the plugin asks an address that the owner didn't name

The README lists what the switch can't do, for example hold an agent that may change its own settings. Those are known.

This project belongs to AINRA, and the
[security policy of AINRA](https://github.com/AINRA-organization/ainra/blob/main/SECURITY.md) says how we handle a
report and publish a repair.
