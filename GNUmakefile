##############################################################################
# Copyright (c) 2026 Jeffrey H. Johnson <johnsonjh.dev@gmail.com>
# Copyright (c) 2026 The DPS8M Development Team
# SPDX-License-Identifier: MIT
# scspell-id: 3d74f47e-f07e-11f1-9053-80ee73e9b8e7
##############################################################################

CC      ?= gcc
CFLAGS  ?= -std=c89 -pedantic -Wall -Wextra -Werror -O3
TARGET   = speck

##############################################################################

all: $(TARGET)

##############################################################################

$(TARGET): speck.c
	$(CC) $(CFLAGS) speck.c -o $(TARGET)

##############################################################################

test: $(TARGET)
	./$(TARGET) test
	@printf '\n%s\n' "*** Tests passed ***"

##############################################################################

sanitize: speck.c
	$(CC) -std=c89 -pedantic -Wall -Wextra -Werror -g -O1 \
		-fsanitize=address,undefined speck.c -o speck_san
	./speck_san test
	rm -f speck_san
	@printf '\n%s\n' "*** Tests passed ***"

##############################################################################

lint:
	"$${MAKE:-$(MAKE)}" distclean
	"$${MAKE:-$(MAKE)}"
	"$${MAKE:-$(MAKE)}" clean
	"$${MAKE:-$(MAKE)}" test
	"$${MAKE:-$(MAKE)}" sanitize
	"$${MAKE:-$(MAKE)}" clean

##############################################################################

scc: README.md
	"$${MAKE:-$(MAKE)}" distclean
	awk '/<!-- scc-start -->/ { \
		print; system("scc \
			--exclude-file LICENSE,README.md,README.awk,log.pvs \
			--exclude-file SBOM.spdx,compile_commands.json,REUSE.toml \
			--exclude-dir LICENSES,.git,pvsreport \
			--no-cocomo -u --no-size -s lines -f html-table; \
			printf \"\n%s\n\" \"<!-- scc-end -->\""); \
			skip=1; next } \
		skip && /<!-- scc-end -->/ { skip=0; next } \
		!skip' README.md > README.awk && \
	mv -f README.awk README.md && \
	expand README.md > README.out && \
	mv -f README.out README.md

##############################################################################

clean distclean:
	rm -f $(TARGET) speck_san *.o

##############################################################################

.PHONY: all test sanitize lint scc clean distclean

##############################################################################
# Local Variables:
# mode: makefile
# indent-tabs-mode: t
# tab-width: 4
# whitespace-style: (tabs tab-mark)
# whitespace-display-mappings: ((tab-mark 9 [45] [45]))
# fill-column: 78
# eval: (setq-local whitespace-display-mappings
#                   '((tab-mark 9
#                               [45 45 62]
#                               [45 45 62])))
# eval: (whitespace-mode 1)
# eval: (setq-local display-fill-column-indicator-column 78)
# eval: (display-fill-column-indicator-mode 1)
# End:
##############################################################################
# vim: set ft=make ts=4 ai noexpandtab list listchars=tab\:\>\- cc=78 :
##############################################################################
