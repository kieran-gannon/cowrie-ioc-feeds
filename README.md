# Honeypot IOC Feeds

Daily indicators of compromise from honeypot sensors in **Singapore** and **New York**. Both run Cowrie SSH. Singapore also runs Docker, Redis, Ollama, OpenAI-compatible API, and Ray Dashboard decoys. New York runs OpenClaw gateway and Open WebUI decoys.

[Browse the IOC feeds](https://feeds.kierangannon.net/)

## The sensors

The Singapore sensor emulates an **Ubuntu 24.04 AI inference node with an NVIDIA A100 80 GB**. Its simulated model catalog advertises Qwen4, Qwen3.8, Gemma 4, and Kimi K3.1 Pro via an Ollama Cloud tag. The decoys observe GPU reconnaissance, attempted abuse of inference APIs, and malicious job submissions. New York emulates an **Ubuntu 24.04 AI development workstation with an NVIDIA RTX 4090**. Its OpenClaw gateway and Galah-backed Open WebUI decoys record attempts to abuse agent tools and web interfaces. Verified OpenClaw payload captures can contribute to the shared feeds through the existing NYC receipt stream. SSH observations from both sensors are merged into the same feeds. The public Docker feed uses Singapore’s observations.

Cowrie's emulated shell handles supported commands first. On the Singapore sensor, a bounded LLM fallback can simulate terminal output for unsupported commands. The fallback has no access to the underlying host shell. Telemetry distinguishes native emulation from model-generated responses, so simulated output stays separate from observed activity.

The companion Ollama and Docker decoys record attempts to interact with inference and container APIs.

## The feeds

An independent, rule-based pipeline publishes feeds daily for the preceding UTC day. The directory includes high-confidence IP blocklists, GPU-related activity, Ollama and Docker abuse, observed file hashes, and SSH client fingerprints. The pipeline filters known benign scanners and validation traffic before publishing and provides a SHA-256 manifest for the feed files.

The seven-day payload delivery feed lists defanged URLs and hosts from fetch commands and download events. It distinguishes attempted fetches from captured files, counts distinct sessions, and includes SHA-256 hashes when Cowrie records a capture. Published delivery URLs omit credentials, query strings, and fragments.

## License

The pipeline code and documentation are available under the [MIT License](LICENSE).
