LDFLAGS=-L/opt/homebrew/lib
CFLAGS=-I/opt/homebrew/include

all: snmp_dumper snmp_iftable.zeek snmp_ifxtable.zeek snmp_ipaddrtable.zeek snmp_hrstoragetable.zeek
clean:
	rm -f *.json snmp_*.zeek *.log

snmp_dumper: app.c
	gcc $(CFLAGS) $(LDFLAGS) -std=c23 -o snmp_dumper app.c $(shell net-snmp-config --libs) -lcjson

snmp_iftable.json: snmp_dumper
	./snmp_dumper > snmp_iftable.json

snmp_ifxtable.json: snmp_dumper
	./snmp_dumper 1.3.6.1.2.1.31.1.1.1 > snmp_ifxtable.json

snmp_ipaddrtable.json: snmp_dumper
	./snmp_dumper 1.3.6.1.2.1.4.20.1 > snmp_ipaddrtable.json

snmp_hrstoragetable.json: snmp_dumper
	./snmp_dumper 1.3.6.1.2.1.25.2.3.1 > snmp_hrstoragetable.json

snmp_%.zeek: zeek.j2 snmp_%.json
	./render.py snmp_$*.json > $@
