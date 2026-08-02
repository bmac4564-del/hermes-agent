PYTHON ?= python3
RUNTIME_ROOT ?= /tmp/router-v2-component-test-$(USER)

.PHONY: test unit integration build verify start health query stop

test:
	$(PYTHON) run_tests.py

unit:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

integration:
	$(PYTHON) run_integration_test.py

build:
	$(PYTHON) build_lane.py --root "$(RUNTIME_ROOT)"

verify:
	$(PYTHON) "$(RUNTIME_ROOT)/lane.py" verify --root "$(RUNTIME_ROOT)"

start:
	$(PYTHON) "$(RUNTIME_ROOT)/lane.py" start --root "$(RUNTIME_ROOT)"

health:
	$(PYTHON) "$(RUNTIME_ROOT)/lane.py" health --root "$(RUNTIME_ROOT)"

query:
	$(PYTHON) "$(RUNTIME_ROOT)/lane.py" query --root "$(RUNTIME_ROOT)" --task "$(TASK)"

stop:
	$(PYTHON) "$(RUNTIME_ROOT)/lane.py" stop --root "$(RUNTIME_ROOT)"
