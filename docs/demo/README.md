# Recording the demos

Both recordings are made with [VHS](https://github.com/charmbracelet/vhs) 2.

| Tape | Shows | Needs | Writes |
| --- | --- | --- | --- |
| [`quickstart.tape`](quickstart.tape) | Start with Docker Compose, the logs, an SSH and an HTTP decoy with static answers | Docker | `docs/public/readme/demo.gif`, the demo in the main README |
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

To record on your own machine, build the image first. The ports 2222 and 8080 must be free, and no other container may have the name `gideon`:

```bash
docker compose -f docker-compose.yml -f docs/demo/quickstart/compose.yml build
vhs docs/demo/quickstart.tape
docker compose -f docker-compose.yml -f docs/demo/quickstart/compose.yml down
```

The tape types `docker compose up -d` and sets `COMPOSE_FILE`, so that Compose also reads [`quickstart/compose.yml`](quickstart/compose.yml). That overlay replaces the full bundle with two static decoys, publishes them on `127.0.0.1` only, and keeps the state in memory. Its [`quickstart/gideon.yaml`](quickstart/gideon.yaml) sets `core.banner: always`, because `docker logs` is not a terminal. It also selects the fictional organization in [`quickstart/demo.yaml`](quickstart/demo.yaml), so the log has no warnings about generated names. Never use those names for a real decoy. A plain `docker compose up -d` starts every service in `configurations/services` on all interfaces.

The prompt is fixed, and `ssh` ignores your own configuration, so nothing from your machine appears in the recording. The tape waits for each expected output and fails when it does not appear.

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
