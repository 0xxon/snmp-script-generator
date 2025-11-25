LDFLAGS=-L/opt/homebrew/lib
CFLAGS=-I/opt/homebrew/include

all: snmp_dumper

snmp_dumper: app.c
	gcc $(CFLAGS) $(LDFLAGS) -std=c23 -o snmp_dumper app.c $(shell net-snmp-config --libs) -lcjson

