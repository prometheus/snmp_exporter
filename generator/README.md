
# SNMP Exporter Config Generator

This config generator uses NetSNMP to parse MIBs, and generates configs for the snmp_exporter using them.

## Building

Due to the dynamic dependency on NetSNMP, you must build the generator yourself.

```
# Debian-based distributions.
sudo apt-get install unzip build-essential libsnmp-dev curl golang-go git # Debian-based distros
# Redhat-based distributions.
sudo yum install gcc make net-snmp net-snmp-utils net-snmp-libs net-snmp-devel golang-bin git patch # RHEL-based distros

git clone https://github.com/prometheus/snmp_exporter.git
cd snmp_exporter/generator
make generator mibs
```
## Preparation

It is recommended to have a directory per device family which contains the mibs dir for the device family,
a logical link to the generator executable and the generator.yml configuration file. This is to avoid name space collisions
in the MIB definition. Keep only the required MIBS in the mibs directory for the devices.
Then merge all the resulting snmp.yml files into one main file that will be used by the snmp_exporter collector.

## Running

```sh
make generate
```

The generator reads in the simplified collection instructions from `generator.yml` and writes to `snmp.yml`. Only the snmp.yml file is used
by the snmp_exporter executable to collect data from the snmp enabled devices.

Additional command are available for debugging, use the `help` command to see them.

After building, you can pass a directories of mibs, a path to the `generator.yml`
file and the intended path of your output file e.g. `snmp.yml` to the `generate`
command like so,
```bash
./generator generate \
  -m /tmp/deviceFamilyMibs \
  -m /tmp/sharedMibs \
  -g /tmp/generator.yml \
  -o /tmp/snmp.yml
```

### MIB Parsing options

The parsing of MIBs can be controlled using the `--snmp.mibopts` flag. The available values depend on the net-snmp version used to build the generator.

Example from net-snmp 5.9.1:

```
Toggle various defaults controlling MIB parsing:
  u:  allow the use of underlines in MIB symbols
  c:  disallow the use of "--" to terminate comments
  d:  save the DESCRIPTIONs of the MIB objects
  e:  disable errors when MIB symbols conflict
  w:  enable warnings when MIB symbols conflict
  W:  enable detailed warnings when MIB symbols conflict
  R:  replace MIB symbols from latest module
```

## Docker Users

If you would like to run the generator in docker to generate your `snmp.yml` config run the following commands.

The Docker image expects a directory containing the `generator.yml` and a directory called `mibs` that contains all MIBs you wish to use.

This example will generate the example `snmp.yml` which is included in the top level of the snmp_exporter repo:

```sh
make docker-generate
```

## File Format

`generator.yml` provides a list of auths and modules. Each module defines what to collect from a device type.
The simplest module is just a name and a set of OIDs to walk.

```yaml
auths:
  auth_name:
    version: 2  # SNMP version to use. Defaults to 2.
                # 1 will use GETNEXT, 2 and 3 use GETBULK.

    # Community string is used with SNMP v1 and v2. Defaults to "public".
    community: public

    # v3 has different and more complex settings.
    # Which are required depends on the security_level.
    # The equivalent options on NetSNMP commands like snmpbulkwalk
    # and snmpget are also listed. See snmpcmd(1).
    username: user  # Required, no default. -u option to NetSNMP.
    security_level: noAuthNoPriv  # Defaults to noAuthNoPriv. -l option to NetSNMP.
                                  # Can be noAuthNoPriv, authNoPriv or authPriv.
    password: pass  # Has no default. Also known as authKey, -A option to NetSNMP.
                    # Required if security_level is authNoPriv or authPriv.
    auth_protocol: MD5  # MD5, SHA, SHA224, SHA256, SHA384, or SHA512. Defaults to MD5. -a option to NetSNMP.
                        # Used if security_level is authNoPriv or authPriv.
    priv_protocol: DES  # DES, AES, AES192, AES256, AES192C, or AES256C. Defaults to DES. -x option to NetSNMP.
                        # Used if security_level is authPriv. Cisco IOS and IOS XE need AES192C or AES256C
    priv_password: otherPass # Has no default. Also known as privKey, -X option to NetSNMP.
                             # Required if security_level is authPriv.
    context_name: context # Has no default. -n option to NetSNMP.
                          # Required if context is configured on the device.

modules:
  module_name:  # The module name. You can have as many modules as you want.
    # List of OIDs to walk. Can also be SNMP object names or specific instances.
    # Object names can be fully-qualified with the MIB name separated by `::`.
    walk:
      - 1.3.6.1.2.1.2              # Same as "interfaces"
      - "SNMPv2-MIB::sysUpTime"    # Same as "1.3.6.1.2.1.1.3"
      - 1.3.6.1.2.1.31.1.1.1.6.40  # Instance of "ifHCInOctets" with index "40"
      - 1.3.6.1.2.1.2.2.1.4        # Same as ifMtu (used for filter example)
      - bsnDot11EssSsid            # Same as 1.3.6.1.4.1.14179.2.1.1.1.2 (used for filter example)

    max_repetitions: 25  # How many objects to request with GET/GETBULK, defaults to 25.
                         # May need to be reduced for buggy devices.
    retries: 3   # How many times to retry a failed request, defaults to 3.
    timeout: 5s  # Timeout for each individual SNMP request, defaults to 5s.

    allow_nonincreasing_oids: false # Do not check whether the returned OIDs are increasing, defaults to false
                                    # Some agents return OIDs out of order, but can complete the walk anyway.
                                    # -Cc option of NetSNMP

    use_unconnected_udp_socket: false # Use a unconnected udp socket, defaults to false
                                      # Some multi-homed network gear isn't smart enough to send SNMP responses
                                      # from the address it received the requests on. To work around that,
                                      # we can open unconnected UDP socket and use sendto/recvfrom

    lookups:  # Optional list of lookups to perform.
              # The default for `keep_source_indexes` is false. Indexes must be unique for this option to be used.

      # If the index of a table is bsnDot11EssIndex, usually that'd be the label
      # on the resulting metrics from that table. Instead, use the index to
      # lookup the bsnDot11EssSsid table entry and create a bsnDot11EssSsid label
      # with that value.
      - source_indexes: [bsnDot11EssIndex]
        lookup: bsnDot11EssSsid
        drop_source_indexes: false  # If true, delete source index labels for this lookup.
                                    # This avoids label clutter when the new index is unique.
        display_hint: "@mib"        # RFC 2579 DISPLAY-HINT to format the lookup value as a string.
                                    # Useful when lookup values display as hex (e.g., 0x48656C6C6F) instead of text.
                                    # Use "@mib" to use the hint from the MIB, or provide a custom hint string.

      # It is also possible to chain lookups or use multiple labels to gather label values.
      # This might be helpful to resolve multiple index labels to a proper human readable label.
      # Please be aware that ordering matters here.

      # In this example, we first do a lookup to get the `cbQosConfigIndex` as another label.
      - source_indexes: [cbQosPolicyIndex, cbQosObjectsIndex]
        lookup: cbQosConfigIndex
      # Using the newly added label, we have another lookup to fetch the `cbQosCMName` based on `cbQosConfigIndex`.
      - source_indexes: [cbQosConfigIndex]
        lookup: cbQosCMName

    overrides: # Allows for per-module overrides of bits of MIBs
      metricName:
        ignore: true # Drops the metric from the output.
        help: "string" # Override the generated HELP text provided by the MIB Description.
        name: "string" # Override the OID name provided in the MIB Description.
        regex_extracts:
          Temp: # A new metric will be created appending this to the metricName to become metricNameTemp.
            - regex: '(.*)' # Regex to extract a value from the returned SNMP walks's value.
              value: '$1' # The result will be parsed as a float64, defaults to $1.
          Status:
            - regex: '.*Example'
              value: '1' # The first entry whose regex matches and whose value parses wins.
            - regex: '.*'
              value: '0'
        datetime_pattern: # Used if type = ParseDateAndTime. Uses the strptime format (See: man 3 strptime)
        offset: 1.0 # Add the value to the same. Applied after scale.
        scale: 1.0 # Scale the value of the sample by this value.
        scale_from: # Scale the value by factors read from other objects in the same table row. See below.
          - oid: entPhySensorScale # Object name or numeric OID in the same table as the metric.
            exponent_multiplier: 3 # The factor is 10^(exponent_multiplier * value + exponent_offset). Defaults to 1.
            exponent_offset: -27   # Defaults to 0.
        type: DisplayString # Override the metric type, possible types are:
                             #   gauge:   An integer with type gauge.
                             #   counter: An integer with type counter.
                             #   OctetString: A bit string, rendered as 0xff34.
                             #   DateAndTime: An RFC 2579 DateAndTime byte sequence. If the device has no time zone data, UTC is used.
                             #   ParseDateAndTime: Parse a DisplayString and return the timestamp. See datetime_pattern config option
                             #   ParseFloatString: Parse the value as a DisplayString and return the float64 value.
                             #   NTPTimeStamp: Parse the NTP timestamp (RFC-1305, March 1992, Section 3.1) and return Unix timestamp as float.
                             #   DisplayString: An ASCII or UTF-8 string.
                             #   PhysAddress48: A 48 bit MAC address, rendered as 00:01:02:03:04:ff.
                             #   Float: A 32 bit floating-point value with type gauge.
                             #   Double: A 64 bit floating-point value with type gauge.
                             #   InetAddressIPv4: An IPv4 address, rendered as 192.0.0.8.
                             #   InetAddressIPv6: An IPv6 address, rendered as 0102:0304:0506:0708:090A:0B0C:0D0E:0F10.
                             #   InetAddress: An InetAddress per RFC 4001. Must be preceded by an InetAddressType.
                             #   InetAddressMissingSize: An InetAddress that violates section 4.1 of RFC 4001 by
                             #       not having the size in the index. Must be preceded by an InetAddressType.
                             #   EnumAsInfo: An enum for which a single timeseries is created. Good for constant values.
                             #   EnumAsStateSet: An enum with a time series per state. Good for variable low-cardinality enums.
                             #   Bits: An RFC 2578 BITS construct, which produces a StateSet with a time series per bit.
        display_hint: "255a" # RFC 2579 DISPLAY-HINT to format OctetString values as readable strings.
                             # Useful when vendor-specific types display as hex instead of text.
                             # Use "@mib" to use the hint from the MIB, or provide a custom hint.
                             # Only applies to OctetString types; ignored for types with dedicated handlers.
                             # See the "DISPLAY-HINT for OctetString" section below for format details.

    filters: # Define filters to collect only a subset of OID table indices
      static: # static filters are handled in the generator. They will convert walks to multiple gets with the specified indices
              # in the resulting snmp.yml output.
              # the index filter will reduce a walk of a table to only the defined indices to get
              # If one of the target OIDs is used in a lookup, the filter will apply ALL tables using this lookup
              # For a network switch, this could be used to collect a subset of interfaces such as uplinks
              # For a router, this could be used to collect all real ports but not vlans and other virtual interfaces
              # Specifying ifAlias or ifName if they are used in lookups with ifIndex will apply to the filter to
              # all the OIDs that depend on the lookup, such as ifSpeed, ifInHcOctets, etc.
              # This feature applies to any table(s) OIDs using a common index
        - targets:
          - bsnDot11EssSsid
          indices: ["2","3","4"]  # List of interface indices to get

      dynamic: # dynamic filters are handed by the snmp exporter. The generator will simply pass on the configuration in the snmp.yml.
    # Note: Only the dynamic filters are included in the generated snmp.yml and passed to the snmp_exporter.
    # Static filters are handled at generation time by the generator and do not appear in the runtime configuration.
               # The exporter will do a snmp walk of the oid and will restrict snmp walk made on the targets
               # to the index matching the value in the values list.
               # This would be typically used to specify a filter for interfaces with a certain name in ifAlias, ifSpeed or admin status.
               # For example, only get interfaces that a gig and faster, or get interfaces that are named Up or interfaces that are admin Up
        - oid: 1.3.6.1.2.1.2.2.1.7
          targets:
            - "1.3.6.1.2.1.2.2.1.4"
          values: ["1", "2"]
```

### EnumAsInfo and EnumAsStateSet

SNMP contains the concept of integer indexed enumerations (enums). There are two ways
to represent these strings in Prometheus. They can be "info" metrics, or they can be
"state sets". SNMP does not specify which should be used, and it's up to the use case
of the data. Some users may also prefer the raw integer value, rather than the string.

#### Enum indexes and lookups

When an SNMP column with MIB enum values is used as a table **index** or **lookup**,
the generator defaults to `EnumAsInfo` and the exporter emits human-readable strings
in **label values** instead of numeric strings. For example:

```
# Before (numeric label)
cempMemPoolUsed{cempMemPoolType="3", ...}

# After (human-readable label)
cempMemPoolUsed{cempMemPoolType="ioMemory", ...}
```

This applies when regenerating any module, not only the default `snmp.yml`. Plain
integer indexes (such as `ifIndex`) and string lookups (such as `ifDescr`) are
unchanged. Unknown enum values fall back to the decimal string (e.g. `"99"`).

To keep numeric label values, override the column with `type: gauge`:

```yaml
modules:
  cisco_device:
    overrides:
      cempMemPoolType:
        type: gauge
```

#### Enum metric columns

For enum columns exported as their own metrics (not just as indexes or lookups), use
one of the two overrides to control how the sample is represented:

`EnumAsInfo` should be used for properties that provide inventory-like data. For example
a device type, the name of a colour etc. It is important that this value is constant.

`EnumAsStateSet` should be used for things that represent state or that you might want
to alert on. For example the link state, is it up or down, is it in an error state,
whether a panel is open or closed etc. Please be careful to not use this for high
cardinality values as it will generate 1 time series per possible value.

### Scale factors from other objects

Some tables report a value together with the scale that applies to it in
another column of the same row. The ENTITY-SENSOR-MIB is the usual example: the
actual reading of `entPhySensorValue` is
`entPhySensorValue * 10^(3 * (entPhySensorScale - 9) - entPhySensorPrecision)`.

The `scale_from` override reads each listed object at the same index as the
metric and multiplies the sample by `10^(exponent_multiplier * value + exponent_offset)`.
`exponent_multiplier` defaults to 1 and `exponent_offset` to 0. The source
object is added to the walk automatically and must be an integer in the same
table as the metric. The factors combine with the static `scale` and `offset`
options, with `offset` applied last.

```yaml
modules:
  entity_sensors:
    walk: [entPhySensorValue]
    lookups:
      - source_indexes: [entPhysicalIndex]
        lookup: entPhysicalDescr
    overrides:
      entPhysicalDescr: {ignore: true}
      entPhySensorValue:
        scale_from:
          - oid: entPhySensorScale      # units(9) is 1, milli(8) is 10^-3, kilo(10) is 10^3.
            exponent_multiplier: 3
            exponent_offset: -27
          - oid: entPhySensorPrecision  # The number of decimal places in the value.
            exponent_multiplier: -1
```

If a source object is missing for a row, or is not an integer, the sample for
that row is dropped instead of being exported unscaled. Like `scale`, the
option only applies to numeric values and values taken from `regex_extracts`,
not to the enum and bit types.

### DISPLAY-HINT for OctetString

When the snmp_exporter encounters an OctetString with an unknown textual convention, it
renders the value as hexadecimal (e.g., `0x506F776572456467652052373530`). This often
happens with vendor-specific types that have a DISPLAY-HINT in the MIB but no built-in
handler in the exporter.

The `display_hint` override lets you format these values as readable strings. Use `@mib`
to apply the hint from the MIB (resolved through TC imports), or provide a custom hint string.

Hint format (RFC 2579 Section 3.1): each specifier is `<length><format><separator>` where:
- `length` - bytes to consume per application (e.g., `1`, `2`, `255`)
- `format` - output format: `a` (ASCII), `t` (UTF-8), `d` (decimal), `x` (hex), `o` (octal)
- `separator` - optional character emitted after each application (e.g., `:`, `.`, `-`)

The last specifier repeats for remaining data (implicit repetition). For example, `1x:`
applied to 6 bytes produces `AA:BB:CC:DD:EE:FF` - the `1x:` spec repeats 6 times.

Common patterns:
| Hint | Description | Example Output |
|------|-------------|----------------|
| `255a` | ASCII text | `PowerEdge R750` |
| `32a`, `64a` | ASCII with different length limits | `eth0` |
| `1x:` | Hex bytes, colon separator (MAC) | `00:1A:2B:3C:4D:5E` |
| `1x-` | Hex bytes, dash separator (Windows MAC) | `00-1A-2B-3C-4D-5E` |
| `1x` | Hex bytes, no separator | `001A2B3C4D5E` |
| `1d.` | Decimal bytes, dot separator (IPv4) | `192.168.1.1` |
| `2x:` | Hex pairs, colon separator (IPv6) | `2001:0DB8:0000:0001` |
| `1x:1x:1x:1x:1x:1x:1x:1x` | 8-byte WWN (Fibre Channel) | `20:00:00:1B:32:A1:C0:9F` |

Notes:
- The length number is bytes consumed per application, not a maximum string length
- `a` and `t` are usually interchangeable; `t` indicates UTF-8 explicitly
- Hex output (`x`) is uppercase and zero-padded (e.g., `1x` outputs `0A` not `A`)
- Trailing separators are automatically suppressed
- Can be combined with `regex_extracts`: `display_hint` formats the value, then `regex_extracts` matches against the result

Example: A vendor MIB defines `modelName` with hint `255a`, but the exporter shows
`0x506F77657245646765` instead of `PowerEdge`. Adding `display_hint: "@mib"` to the
override will format it correctly.

See https://www.rfc-editor.org/rfc/rfc2579#section-3.1 for the full specification.

This only applies to OctetString types. Types with dedicated handlers (DisplayString,
PhysAddress48, InetAddressIPv4, etc.) ignore this setting.

## Where to get MIBs

Many vendor MIBs are already included via the
[prometheus-community/snmp](https://github.com/prometheus-community/snmp)
repository. Run `make mibs` in the generator directory to download all
supported MIBs automatically.

For MIBs not yet covered, check the vendor's support or developer portal
directly. Vendor MIBs contributed to `prometheus-community/snmp` are
preferred over direct vendor links as they are maintained and versioned
centrally.

https://github.com/librenms/librenms/tree/master/mibs can also be a good source of MIBs.

http://oidref.com is recommended for browsing MIBs.
