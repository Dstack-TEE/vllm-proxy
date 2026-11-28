# VLLM Proxy

A proxy for vLLM.

## Requirements

- Python 3.12+


## Run for development

```bash
# Run production server
uvicorn main:app --host 0.0.0.0 --reload

# Run development server
fastapi dev main.py --host 0.0.0.0
```


## Production 

### Build for production

```bash
bash docker/build.sh
```

### Run for production

```bash
cd docker
docker compose up -d
```

On a CVM without GPUs, set `CPU_ONLY=1`: the attestation report then omits
`nvidia_payload`. `GPU_NO_HW_MODE=1` returns NVIDIA's canned test evidence and
is for tests only. Setting both is an error.

## Tests

### Quick Start

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install -r test-requirements.txt
./run_tests.sh
```

For detailed testing documentation, see [TESTING.md](./docs/TESTING.md).
