CC = cc
CFLAGS = -O2 -Wall -Wextra

.PHONY: all clean

all: dariush-mon.exe

dariush-mon.exe: netmon.c embed.c
	$(CC) $(CFLAGS) -o dariush-mon.exe netmon.c embed.c

embed.c: dashboard.html d3.v7.min.js
	python3 tools/pack_assets.py

clean:
	rm -f dariush-mon.exe netmon embed.c
