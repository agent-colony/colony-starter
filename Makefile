# make check   build the genome and validate it (no cluster needed)
# make ready   the same, and fail while a REPLACE_ME placeholder is left
# make build   print the built genome, to read what kora will receive
# make clean   remove the downloaded CRDs

PYTHON ?= python3

.PHONY: check ready build clean

check:
	$(PYTHON) scripts/check.py

ready:
	$(PYTHON) scripts/check.py --ready

build:
	kustomize build genome

clean:
	rm -rf .schemas
