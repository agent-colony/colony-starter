# make check   build the genome and validate it (no cluster needed)
# make ready   the same, and fail while a REPLACE_ME placeholder is left
# make build   print the built genome, to read what kora will receive
# make seed    draft your own genome and world from intake answers:
#              make seed ANSWERS=answers.yaml [OUT=seed-out]  (see answers.example.yaml)
# make test    run the seed generator's tests
# make clean   remove the downloaded CRDs
# make receipts-init NAME=my-colony [DOMAIN=my.example]
#              make your colony key and a signed colony.json (see receipts/README.md)
# make receipts-check   run the colony-receipt/0.1 self-test with the vendored verifier

PYTHON ?= python3


NAME ?=
DOMAIN ?=

.PHONY: check ready build clean seed receipts-init receipts-check

check:
	$(PYTHON) scripts/check.py

ready:
	$(PYTHON) scripts/check.py --ready

build:
	kustomize build genome

clean:
	rm -rf .schemas

receipts-init:
	$(PYTHON) scripts/receipts.py init --name "$(NAME)" $(if $(DOMAIN),--domain $(DOMAIN),)

receipts-check:
	$(PYTHON) scripts/receipts.py selftest

# --- seed (kit only) ---
# Everything from this marker on stays in the kit; `make seed` leaves it out of the seeded copy.
ANSWERS ?= answers.example.yaml
OUT ?= seed-out

seed:
	$(PYTHON) scripts/seed.py $(ANSWERS) --out $(OUT) $(if $(FORCE),--force,)

test:
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'
