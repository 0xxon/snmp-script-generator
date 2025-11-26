LDFLAGS=-L/opt/homebrew/lib
CFLAGS=-I/opt/homebrew/include

all: snmp_dumper snmp_iftable.zeek
clean:
	rm *.json *.zeek *.log

snmp_dumper: app.c
	gcc $(CFLAGS) $(LDFLAGS) -std=c23 -o snmp_dumper app.c $(shell net-snmp-config --libs) -lcjson

snmp_iftable.json: snmp_dumper
	./snmp_dumper > snmp_iftable.json

snmp_iftable.zeek: snmp_iftable.json
	./render.py ./snmp_iftable.json > snmp_iftable.zeek
