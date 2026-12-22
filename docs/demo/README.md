# Recording the README demo

The demo in the main README is recorded with [VHS](https://github.com/charmbracelet/vhs) from [`demo.tape`](demo.tape). The tape connects to a local LLM-powered SSH decoy, types a short attacker session, and writes `docs/public/readme/demo.gif`.

Run every command from the repository root.

## Prerequisites

- VHS: `brew install vhs`
- Docker, or Go to run the decoy from source
- An OpenAI-compatible chat completions endpoint

## 1. Set the LLM variables

Export these in the shell that starts the decoy. `GIDEON_LLM_HOST` is the full request URL.

```bash
export GIDEON_LLM_HOST="https://llm.example/v1/chat/completions"
export GIDEON_LLM_MODEL="your-model"
read -rs GIDEON_LLM_API_KEY && export GIDEON_LLM_API_KEY
```

`read -rs` waits for you to paste the key and press Enter, and keeps it out of the shell history.

A local Ollama works too. Its URL is `http://localhost:11434/v1/chat/completions` when the decoy runs from source, and `http://host.docker.internal:11434/v1/chat/completions` when it runs in Docker Desktop, because `localhost` inside a container is the container itself. Ollama ignores the key, but the runtime needs one: set it to any non-empty value.

## 2. Start the decoy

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

## 3. Record

In a second terminal:

```bash
vhs docs/demo/demo.tape
```

The recording takes about 30 to 40 seconds with a responsive model. If a reply takes longer than 25 seconds, VHS stops with an error.

Restart the decoy before each new take. It remembers earlier commands from the same address and user, so they would show up in the next recording.

## 4. Check and commit

```bash
open docs/public/readme/demo.gif
```

Check that every command got a believable reply. `command not found` after every command means the LLM request failed: read the decoy's log. Replies are generated, so record again if one looks wrong.

Then make the main `README.md` show `docs/public/readme/demo.gif`: remove the old video line and uncomment the image line below it, if that has not been done yet. The translations in `docs/readme/` embed the same video and use the path `../public/readme/demo.gif`.

```bash
git add docs/public/readme/demo.gif README.md docs/readme
git commit -m "docs: update README demo recording"
```

Stop the decoy with Ctrl+C.

## Keep secrets out of the recording

The recording shows only the SSH session, never the key or the endpoint. Keep it that way: set them only in the shell that runs the decoy, and never write them in `demo.tape` or in the service file.
