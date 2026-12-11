INSTALL_DIR ?= $(HOME)/.local/share/chkpt-automation

.PHONY: install check
install:
	install -d -m 0700 "$(INSTALL_DIR)"
	install -m 0700 chkpt "$(INSTALL_DIR)/chkpt"
	install -m 0600 archive.py plane.py extension.js "$(INSTALL_DIR)/"

check:
	python3 -m unittest discover -s tests
	bun test ./tests/native-routes.test.mjs
