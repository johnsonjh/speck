##############################################################################
# Copyright (c) 2026 Jeffrey H. Johnson <johnsonjh.dev@gmail.com>
# Copyright (c) 2026 The DPS8M Development Team
# SPDX-License-Identifier: MIT
# scspell-id: 3d74f47e-f07e-11f1-9053-80ee73e9b8e7
##############################################################################

CC ?= gcc
CFLAGS ?= -std=c89 -pedantic -D_ALL_SOURCE -D_GNU_SOURCE -D__EXTENSIONS__ \
	-Wall -Wextra -Werror -O3
TARGET = speck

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

cppcheck: speck.c
	$${CPPCHECK:-cppcheck} \
		--enable=warning,style,performance,portability,unusedFunction \
		--force --check-level=exhaustive --std=c89 --inline-suppr \
		--inconclusive --error-exitcode=99 -D__CPPCHECK__ -D__LINT__ -j 1 \
		--platform=unix64 speck.c

##############################################################################

sanitize: speck.c
	$(CC) -std=c89 -pedantic -Wall -Wextra -Werror -g -O1 \
		-fsanitize=address,undefined speck.c -o speck_san
	./speck_san test
	rm -f speck_san
	@printf '\n%s\n' "*** Tests passed ***"

##############################################################################

oracle: speck.c
	/opt/oracle/developerstudio12.6/bin/lint -O -D__ORACLE_LINT -fd \
		-std=c89 -XCC=no -errchk=structarg,parentheses,locfmtchk \
		-errtags -D_ALL_SOURCE -D_GNU_SOURCE -D__EXTENSIONS__ speck.c
	/opt/oracle/developerstudio12.6/bin/lint -O -D__ORACLE_LINT -fd \
		-std=c89 -XCC=no -errchk=structarg,parentheses,locfmtchk \
		-errtags -D_ALL_SOURCE -D_GNU_SOURCE -DLZ9ANS_PTHREAD \
		-D__EXTENSIONS__ speck.c

##############################################################################

lint:
	diff LICENSE LICENSES/MIT.txt
	editorconfig-checker
	cppi -ac ./speck.c
	codespell .
	reuse lint -q || reuse lint
	flawfinder --quiet --dataonly --omittime --error-level=3 --context -m3 .
	"$${MAKE:-$(MAKE)}" oracle
	"$${MAKE:-$(MAKE)}" cppcheck
	"$${MAKE:-$(MAKE)}" distclean
	"$${MAKE:-$(MAKE)}"
	"$${MAKE:-$(MAKE)}" clean
	"$${MAKE:-$(MAKE)}" test
	"$${MAKE:-$(MAKE)}" sanitize
	"$${MAKE:-$(MAKE)}" clean
	"$${MAKE:-$(MAKE)}" scc
	"$${MAKE:-$(MAKE)}" spdx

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

spdx SBOM.spdx:
	@command -v reuse > /dev/null 2>&1 || exit 0; \
		set -x; reuse spdx \
		--creator-person \
			"DPS8M Development Team (build automation)" \
		--creator-organization \
			"DPS8M Development Team (https://gitlab.com/johnsonjh/speck)" \
		-o SBOM.spdx

##############################################################################

clean distclean:
	rm -f a.out $(TARGET) speck_san *.o

##############################################################################

.PHONY: all test cppcheck sanitize oracle lint scc spdx clean distclean \
	SBOM.spdx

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
