# Recording the demos

Both recordings are made with [VHS](https://github.com/charmbracelet/vhs) 2.

| Tape | Shows | Needs | Writes |
| --- | --- | --- | --- |
| [`quickstart.tape`](quickstart.tape) | Build and start, the logs, an attacker session on an SSH decoy, probes of two HTTP decoys, and the captured events. An offline stub takes the place of the language model | Docker | `docs/public/readme/demo.gif`, the demo in the main README |
| [`demo.tape`](demo.tape) | An attacker session with an LLM-powered SSH decoy | Docker or Go, and an LLM endpoint | `.tmp/demo-llm.gif`, which Git ignores |

Run every command from the repository root.

## README demo: `quickstart.tape`

The [Demo workflow](../../.github/workflows/demo.yml) builds the image from the checkout, plays the tape, and uploads the GIF as the artifact `demo`. It uses no secrets and pushes nothing. Start it for your branch, then download the result of the run:

```bash
gh workflow run demo.yml --ref your-branch
gh run list --workflow demo.yml
gh run download RUN_ID -n demo -D .tmp/demo
```

Look at every scene, copy the file to `docs/public/readme/demo.gif`, and commit it. The main `README.md` and the translations in `docs/readme/` show that path.

To record on your own machine, build and pull the images first. You also need `make` and `jq`. The ports 2222, 8080 and 8090 must be free, and no other container may have the name `gideon` or `gideon-llm-stub`:

```bash
docker compose -f docker-compose.yml -f docs/demo/quickstart/compose.yml build
docker compose -f docker-compose.yml -f docs/demo/quickstart/compose.yml pull llm-stub
vhs docs/demo/quickstart.tape
docker compose -f docker-compose.yml -f docs/demo/quickstart/compose.yml down
```

### The language model is a stub

The SSH decoy on port 2222 uses the real LLM plugin of Gideon, but no language model answers it. The overlay starts [`quickstart/llm-stub.py`](quickstart/llm-stub.py), a small OpenAI-compatible server with canned replies for exactly the commands in the tape. It runs on an internal network without a route to the outside, and needs no key: `not-a-key` in the decoy file is a placeholder. Only the reply to `history` is not canned: it lists the commands that Gideon sent as the context of the session. When you change a command in the tape, add its reply to the stub.

The other decoys are files from `configurations/services` with static answers. To see replies of a real model, use `demo.tape`.

### The demo overlay

The tape types `make gideon.start` and sets `COMPOSE_FILE`, so that Compose also reads [`quickstart/compose.yml`](quickstart/compose.yml). That overlay replaces the full bundle with six decoys, publishes three of them on `127.0.0.1` only, and keeps the state in memory. Its [`quickstart/gideon.yaml`](quickstart/gideon.yaml) sets `core.banner: always`, because `docker logs` is not a terminal, and turns on artifact capture, so the event of the `wget` command lists its URL. Nothing is downloaded. The overlay also selects the fictional organization in [`quickstart/demo.yaml`](quickstart/demo.yaml), so the log has no warnings about generated names. Never use those names for a real decoy. Without `COMPOSE_FILE`, `make gideon.start` starts every service in `configurations/services` on all interfaces.

The prompt is fixed, and `ssh` ignores your own configuration, so nothing from your machine appears in the recording. The events are filtered with `jq`, because the full ones contain the address of the Docker gateway. The tape waits for each expected output and fails when it does not appear.

## LLM demo: `demo.tape`

The tape connects to a local LLM-powered SSH decoy and types a short attacker session.

### Prerequisites

- VHS: `brew install vhs`
- Docker, or Go to run the decoy from source
- An OpenAI-compatible chat completions endpoint

### 1. Set the LLM variables

Export these in the shell that starts the decoy. `GIDEON_LLM_HOST` is the full request URL.

```bash
export GIDEON_LLM_HOST="https://llm.example/v1/chat/completions"
export GIDEON_LLM_MODEL="your-model"
read -rs GIDEON_LLM_API_KEY && export GIDEON_LLM_API_KEY
```

`read -rs` waits for you to paste the key and press Enter, and keeps it out of the shell history.

A local Ollama works too. Its URL is `http://localhost:11434/v1/chat/completions` when the decoy runs from source, and `http://host.docker.internal:11434/v1/chat/completions` when it runs in Docker Desktop, because `localhost` inside a container is the container itself. Ollama ignores the key, but the runtime needs one: set it to any non-empty value.

### 2. Start the decoy

With Docker:

```bash
docker build -t gideon:demo .
docker run --rm --name gideon-demo \
  -p 127.0.0.1:2222:2222 \
  -v "$PWD/docs/demo/services:/configurations/services:ro" \
  -e GIDEON_LLM_HOST -e GIDEON_LLM_MODEL -e GIDEON_LLM_API_KEY \
  gideon:demo --conf-services /configurations/services/
```

No core configuration file is needed: without one, the runtime uses its defaults and logs to the terminal.

With Go, first change `address` in [`services/ssh-2222.yaml`](services/ssh-2222.yaml) to `127.0.0.1:2222` so the decoy is not reachable from your network (do not commit that change), then run:

```bash
go run . validate --conf-services docs/demo/services/
go run . run --conf-services docs/demo/services/
```

### 3. Record

In a second terminal:

```bash
mkdir -p .tmp
vhs docs/demo/demo.tape
```

The recording takes about 30 to 40 seconds with a responsive model. If a reply takes longer than 25 seconds, VHS stops with an error.

Restart the decoy before each new take. It remembers earlier commands from the same address and user, so they would show up in the next recording.

### 4. Check

```bash
open .tmp/demo-llm.gif
```

Check that every command got a believable reply. `command not found` after every command means the LLM request failed: read the decoy's log. Replies are generated, so record again if one looks wrong.

Stop the decoy with Ctrl+C.

### Keep secrets out of the recording

The recording shows only the SSH session, never the key or the endpoint. Keep it that way: set them only in the shell that runs the decoy, and never write them in `demo.tape` or in the service file.
