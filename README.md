# Honeypot IOC Feeds

Daily indicators of compromise from honeypot sensors in **Singapore** and **New York**. Both run Cowrie SSH. Singapore also runs Docker and Ollama API decoys. New York emulates an OpenWrt router with BusyBox, Cowrie Telnet, and a Galah LuCI web decoy.

[Browse the IOC feeds](https://kieran-gannon.github.io/cowrie-ioc-feeds/)

## The sensors

The Singapore SSH decoy presents itself as a **Debian 13 staging server with an NVIDIA Tesla T4**. Its shell and virtual filesystem give visitors a consistent view of a Linux host that looks capable of running GPU workloads. The persona lets the sensor observe how attackers check for GPUs, look for existing workloads, and attempt to deploy miners. New York presents an OpenWrt 23.05.5 edge router with a BusyBox shell and a LuCI-style web interface. SSH observations from both sensors are merged into the same feeds. The public Docker feed uses Singapore’s observations.

Cowrie's emulated shell handles supported commands first. On the Singapore sensor, a bounded LLM fallback can simulate terminal output for unsupported commands. The fallback has no access to the underlying host shell. Telemetry distinguishes native emulation from model-generated responses, so simulated output stays separate from observed activity.

The companion Ollama and Docker decoys record attempts to interact with inference and container APIs.

## The feeds

An independent, rule-based pipeline publishes feeds daily for the preceding UTC day. The directory includes high-confidence IP blocklists, GPU-related activity, Ollama and Docker abuse, observed file hashes, and SSH client fingerprints. The pipeline filters known benign scanners and validation traffic before publishing and provides a SHA-256 manifest for the feed files.

The seven-day payload delivery feed lists defanged URLs and hosts from fetch commands and download events. It distinguishes attempted fetches from captured files, counts distinct sessions, and includes SHA-256 hashes when Cowrie records a capture. Published delivery URLs omit credentials, query strings, and fragments.

## License

The pipeline code and documentation are available under the [MIT License](LICENSE).
