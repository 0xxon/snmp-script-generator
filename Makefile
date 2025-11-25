all: snmp_dumper

snmp_dumper: app.c
	gcc -std=c23 -o snmp_dumper app.c $(shell net-snmp-config --libs)
