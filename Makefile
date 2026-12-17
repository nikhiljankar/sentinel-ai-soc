.PHONY: test-stack test-stack-run test-stack-start test-stack-stop test-stack-clean

test-stack:
	python3 tools/test_stack.py create-and-test

test-stack-run:
	python3 tools/test_stack.py test --state "$(STATE)"

test-stack-start:
	python3 tools/test_stack.py start --state "$(STATE)"

test-stack-stop:
	python3 tools/test_stack.py stop --state "$(STATE)"

test-stack-clean:
	python3 tools/test_stack.py destroy --state "$(STATE)" --confirm "$(CONFIRM)"
