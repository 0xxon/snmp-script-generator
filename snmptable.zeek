module SNMP::Table;

export {
	type CellType: enum {
		OID,
		SIGNED,
		UNSIGNED,
		ADDRESS,
		OCTETS,
		ANY
	};

	type CallbackEntry: record {
		callback: function(c: connection, index: int, value: SNMP::ObjectValue);
		tpe: CellType;
	};

	global register_column: function(oid: string, tpe: CellType, cb: function(c: connection, index: int, value: SNMP::ObjectValue));
}

global cell_callback_register: table[string] of CallbackEntry;

function register_column(oid: string, tpe: CellType, cb: function(c: connection, index: int, value: SNMP::ObjectValue))
	{
	cell_callback_register[oid] = CallbackEntry($callback=cb, $tpe=tpe);
	}

event snmp_response(c: connection, is_orig: bool, header: SNMP::Header, pdu: SNMP::PDU) &priority=5
	{
	for ( _, binding in pdu$bindings )
		{
		local last_dot = rfind_str(binding$oid, ".");
		if ( last_dot == -1 )
			next;

		local split_oid = str_split_indices(binding$oid, vector(0, int_to_count(last_dot), int_to_count(last_dot)+1));
		if ( |split_oid| != 3 )
			next;

		if ( ! is_num(split_oid[2]) )
			next;

		# let's assume this is a cell...
		local cell_id = split_oid[0];
		local cell_row = to_int(split_oid[2]);


		if ( cell_id in cell_callback_register )
			{
			# let'c check the type, if desired by callback
			local cbe = cell_callback_register[cell_id];
			switch ( cbe$tpe )
				{
				case OID:
					if ( ! binding$value?$oid )
						next;
					break;
				case SIGNED:
					if ( ! binding$value?$signed )
						next;
					break;
				case UNSIGNED:
					if ( ! binding$value?$unsigned )
						next;
					break;
				case ADDRESS:
					if ( ! binding$value?$address )
						next;
					break;
				case OCTETS:
					if ( ! binding$value?$octets )
						next;
					break;
				case ANY:
					break;
				}

			cbe$callback(c, cell_row, binding$value);
			}
		}
	}


