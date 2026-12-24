# Wszystkie cele działają jako zwykły użytkownik hosta. Bez sudo.
IMAGE ?= ubuntu:24.04
ARG := $(if $(ID),--id $(ID))
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: test-unit lab-up lab-new lab-status lab-check lab-smoke lab-auth lab-reneg lab-i2 lab-token lab-stop lab-destroy
test-unit:      ; tests/unit/run.sh
lab-up:         ; python3 lab/lab.py up $(ARG) --image $(IMAGE)
lab-new:        ; python3 lab/lab.py up --new --image $(IMAGE)
lab-status:     ; python3 lab/lab.py status $(ARG)
lab-check:      ; python3 lab/lab.py check $(ARG)
lab-smoke:      ; python3 lab/l1.py $(ARG)
lab-auth:       ; python3 lab/l2.py $(ARG) $(if $(TOKENS),--tokens) $(if $(PART),--part $(PART))
lab-reneg:      ; python3 lab/reneg.py $(ARG)
lab-i2:         ; python3 lab/i2.py $(ARG)
lab-token:      ; python3 lab/i2.py $(ARG) --part token
lab-stop:       ; python3 lab/lab.py stop $(ARG)
lab-destroy:    ; python3 lab/lab.py destroy --id $(ID)
