#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/output_api.h>
#include <net-snmp/config_api.h>
#include <stdio.h>
#include <string.h>
#include <cjson/cJSON.h>

/* default oid for testing - iftable */
#define IFTABLE_ENTRY_OID "1.3.6.1.2.1.2.2.1"

const char* get_type_str(int type) {
    switch (type) {
        case TYPE_OTHER:        return "OTHER";
        case TYPE_OBJID:        return "OBJID";
        case TYPE_OCTETSTR:     return "OCTETSTR";
        case TYPE_INTEGER:      return "INTEGER";
        case TYPE_NETADDR:      return "NETADDR";
        case TYPE_IPADDR:       return "IPADDR";
        case TYPE_COUNTER:      return "COUNTER";
        case TYPE_GAUGE:        return "GAUGE";
        case TYPE_TIMETICKS:    return "TIMETICKS";
        case TYPE_OPAQUE:       return "OPAQUE";
        case TYPE_NULL:         return "NULL";
        case TYPE_COUNTER64:    return "COUNTER64";
        case TYPE_BITSTRING:    return "BITSTRING";
        case TYPE_NSAPADDRESS:  return "NSAPADDRESS";
        case TYPE_UINTEGER:     return "UINTEGER";
        case TYPE_UNSIGNED32:   return "UNSIGNED32";
        case TYPE_INTEGER32:    return "INTEGER32";
        default:                return "UNKNOWN";
    }
}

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

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "parent_oid", IFTABLE_ENTRY_OID);
    cJSON_AddStringToObject(root, "parent_label", tree_node->label);
    cJSON *children = cJSON_CreateArray();
    cJSON_AddItemToObject(root, "children", children);


    struct tree *child;
    for (child = tree_node->child_list; child; child = child->next_peer) {
        oid child_oid[MAX_OID_LEN];
        size_t child_oid_len = oid_array_len;

        memcpy(child_oid, oid_array, oid_array_len * sizeof(oid));
        child_oid[child_oid_len++] = child->subid;

        char oid_buf_numeric[512];
        char oid_buf_text[512];

        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_OID_OUTPUT_FORMAT, NETSNMP_OID_OUTPUT_NUMERIC);
        snprint_objid(oid_buf_numeric, sizeof(oid_buf_numeric), child_oid, child_oid_len);

        // Get textual OID
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_OID_OUTPUT_FORMAT, NETSNMP_OID_OUTPUT_FULL);
        snprint_objid(oid_buf_text, sizeof(oid_buf_text), child_oid, child_oid_len);

        // Reset to default
        netsnmp_ds_set_int(NETSNMP_DS_LIBRARY_ID, NETSNMP_DS_LIB_OID_OUTPUT_FORMAT, 0);

        cJSON *child_json = cJSON_CreateObject();
        cJSON_AddStringToObject(child_json, "label", child->label);
        cJSON_AddStringToObject(child_json, "oid_numeric", oid_buf_numeric);
        cJSON_AddStringToObject(child_json, "oid_textual", oid_buf_text);
        cJSON_AddNumberToObject(child_json, "sub_id", child->subid);
        cJSON_AddStringToObject(child_json, "type", get_type_str(child->type));


        if (child->enums) {
            cJSON *enums_json = cJSON_CreateObject();
            struct enum_list *enums;
            for(enums = child->enums; enums; enums = enums->next) {
                char enum_val_str[20];
                sprintf(enum_val_str, "%d", enums->value);
                cJSON_AddStringToObject(enums_json, enum_val_str, enums->label);
            }
            cJSON_AddItemToObject(child_json, "enumerations", enums_json);
        }
        cJSON_AddItemToArray(children, child_json);
    }

    char *json_string = cJSON_Print(root);
    printf("%s\n", json_string);

    cJSON_Delete(root);
    free(json_string);

    shutdown_mib();

    return 0;
}
