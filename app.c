#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <stdio.h>
#include <string.h>

/* default oid for testing - iftable */
#define IFTABLE_ENTRY_OID "1.3.6.1.2.1.2.2.1"

int main() {
    init_snmp("snmpapp");

    oid oid_array[MAX_OID_LEN];
    size_t oid_array_len;
    struct tree *tree_node;

    oid_array_len = MAX_OID_LEN;
    if (read_objid(IFTABLE_ENTRY_OID, oid_array, &oid_array_len) == 0) {
        snmp_perror(IFTABLE_ENTRY_OID);
        fprintf(stderr, "Error converting OID '%s' to subidentifier list.\n", IFTABLE_ENTRY_OID);
        return 1;
    }

    tree_node = get_tree(oid_array, oid_array_len, get_tree_head());
    if (tree_node == NULL) {
        fprintf(stderr, "Could not find a node for OID: %s\n", IFTABLE_ENTRY_OID);
        return 1;
    }

    printf("Children of %s (%s):\n", tree_node->label, IFTABLE_ENTRY_OID);

    struct tree *child;
    for (child = tree_node->child_list; child; child = child->next_peer) {
        oid child_oid[MAX_OID_LEN];
        size_t child_oid_len = oid_array_len;

        memcpy(child_oid, oid_array, oid_array_len * sizeof(oid));
        child_oid[child_oid_len++] = child->subid;

        char oid_buf[512];
        snprint_objid(oid_buf, sizeof(oid_buf), child_oid, child_oid_len);

        printf("  - %-20s (Sub-ID: %ld, Full OID: %s)\n", child->label, child->subid, oid_buf);
    }

    shutdown_mib();

    return 0;
}
