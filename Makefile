# Wszystkie cele działają jako zwykły użytkownik hosta. Bez sudo.
IMAGE ?= ubuntu:24.04
ARG := $(if $(ID),--id $(ID))
export PYTHONDONTWRITEBYTECODE := 1

.PHONY: release release-key test-unit lab-up lab-new lab-status lab-check lab-smoke lab-auth lab-reneg lab-i2 lab-i3 lab-net lab-token lab-examples lab-guide lab-try lab-menu lab-connect lab-stop lab-destroy
release:        ; ./release.sh
release-key:    ; ./release.sh key
test-unit:      ; tests/unit/run.sh
lab-up:         ; python3 lab/lab.py up $(ARG) --image $(IMAGE)
lab-new:        ; python3 lab/lab.py up --new --image $(IMAGE)
lab-status:     ; python3 lab/lab.py status $(ARG)
lab-check:      ; python3 lab/lab.py check $(ARG)
lab-smoke:      ; python3 lab/l1.py $(ARG)
lab-auth:       ; python3 lab/l2.py $(ARG) $(if $(TOKENS),--tokens) $(if $(PART),--part $(PART))
lab-reneg:      ; python3 lab/reneg.py $(ARG)
lab-i2:         ; python3 lab/i2.py $(ARG) $(if $(PART),--part $(PART))
lab-i3:         ; python3 lab/i3.py $(ARG)
lab-net:        ; python3 lab/net.py $(ARG)
lab-token:      ; python3 lab/i2.py $(ARG) --part token
lab-examples:   ; python3 lab/examples.py $(ARG)
lab-try:        ; python3 lab/try.py prepare $(ARG)
lab-menu:       ; @python3 lab/try.py menu $(ARG)
lab-connect:    ; @python3 lab/try.py connect $(ARG) --cn $(CN)
lab-guide:      ; python3 lab/guide.py --image $(IMAGE) --ca $(or $(CA),separate)
lab-stop:       ; python3 lab/lab.py stop $(ARG)
lab-destroy:    ; python3 lab/lab.py destroy --id $(ID)
