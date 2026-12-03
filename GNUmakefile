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

.PHONY: all test sanitize clean

##############################################################################

all: $(TARGET)

##############################################################################

$(TARGET): speck.c
	$(CC) $(CFLAGS) speck.c -o $(TARGET)

##############################################################################

test: $(TARGET)
	./$(TARGET) test

##############################################################################

sanitize: speck.c
	$(CC) -std=c89 -pedantic -Wall -Wextra -Werror -g -O1 \
		-fsanitize=address,undefined speck.c -o speck_san
	./speck_san test
	rm -f speck_san

##############################################################################

clean:
	rm -f $(TARGET) speck_san *.o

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
