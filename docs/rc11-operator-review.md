# RC11 operator test remediation

The RC10 operator ran Full mode on Debian 13.8 AArch64 and Python 3.13.5 against a public Modbus demonstration service. The operator reported 0.12 seconds, one TCP connection attempt, one network observation, two evidence records, zero completed reviews and two blocked reviews. The port suggested Modbus. No application protocol, manufacturer, device model, firmware, protection or advisory applicability was independently established.

Full mode in RC10 did not expand the network scope. A TCP handshake established reachability from the operator's vantage point. The two evidence records represented the transport result and a conventional-port hypothesis. A short elapsed time and a successful execution status measured execution, not depth of assessment.

## What the modes do

| Mode | Activity | Evidence work |
|---|---|---|
| Quick | The approved single TCP connection in the ordinary live workflow, or local import in offline mode | Reports observations and any explicitly imported sources without extra review checks. |
| Full | Exactly the same authorized transport scope as Quick | Reviews firmware applicability against available local advisory data and reviews supplied protection evidence. Each review lists the missing source or the evidence used. |
| Interactive | Exactly the same authorized transport scope as Full | Lets the operator select offline reviews, then continue with the local Copilot or attach evidence to a linked offline report. The linked report retains the earlier TCP result as history and sends no new target traffic. |

Use **Add evidence file** for a protected network's saved PCAP/PCAPNG or exported monitor records and authorized engineering exports. A matched classic-PCAP Modbus Basic Device Identification exchange can contribute three reported values: manufacturer, product code and device revision. The device revision does not become firmware. The target must have sent the matching response, and simulated captures stay separate. Raw bytes, register values and peer addresses are excluded. OPC UA and MQTT matched framing, S7 and industrial Ethernet dissector labels, and HTTP/HTTPS evidence remain available through their existing capture, monitoring and inventory imports.

## Appropriate evidence and prerequisites

- For current service reachability use the approved TCP observation at the applicable vantage point. For protocol evidence use authorized passive monitoring or a documented engineering export. A conventional port does not establish an application protocol.
- For Modbus identity use the manufacturer's diagnostic or inventory export or an existing authorized capture of the documented identification exchange. Modbus itself has no universal way to establish authenticated hardware, firmware or protection posture.
- For Siemens use the applicable official engineering diagnostics from a protected management network. For OPC UA use exported Device Integration properties and authorized endpoint configuration. For MQTT and HTTP/HTTPS use authorized broker, server or engineering configuration exports. For industrial Ethernet use an authorized network monitor or engineering inventory export. Privileged live operations require the appropriate authenticated vendor tooling and explicit authorization. RC11 does not add a remote industrial request path.
- For advisories use official vendor publications or local CVE records, bound to scoped product and firmware evidence. An applicability review does not confirm a vulnerability.

## Before and after

| RC10 operator finding | RC11 behavior |
|---|---|
| Full looked comprehensive despite one TCP connection | The scope preview and compact mode selector explain the same transport limit across modes. The result separates current TCP from historical protocols and lists the next legitimate source for gaps. |
| Two blocked reviews with little context | Separate advisory and protection review outcomes explain the missing inputs. A current supplied protection export completes its evidence review while the advisory review can remain pending. |
| Modbus remained a guess | The TCP-only outcome stays a hypothesis. A separately supplied matched classic-PCAP identification exchange can establish historical Modbus evidence and attributed reported identity fields. |
| New evidence interrupted the operator flow | A linked offline report shows the previous TCP result as history. Attach and Copilot are available directly from the results. |
| Tall controls, clipped actions and noisy recommendations | Binder and port share one row, primary mode selection stays visible, approval controls and scope stay pinned, and recommendations are grouped by exposure, device evidence and advisories. |
| Doctor defaulted to JSON | The terminal and CLI show human-readable capability and prerequisite groups. Automation can request `otsafe doctor --format json`. |

Regression cases use a real loopback TCP connection, fixed authorized local evidence, and optional external lab implementations. The public S7 and anonymized HVAC archives previously used for RC10 are processed offline. They supply historical decoder labels or framing, not verified remote PLC identity. No connection to the public demonstration service was made during RC11 development.

## Measured replay

An actual local loopback listener was used for the RC10 and RC11 comparison. Each Full run made one connection and sent zero application bytes. With no imported evidence, both correctly had zero completed reviews and two outstanding evidence prerequisites. RC11 described each missing input. With a separately selected, dated controlled configuration export, RC11 reported one completed protection evidence review and one outstanding advisory review, still with one TCP connection and zero application bytes.

A controlled classic PCAP exercising Basic Device Identification produced all three expected Modbus identity fields, with firmware left unknown and the record flagged simulated when the input was declared simulated. The previously published S7 status trace independently contributed the historical S7 label through direct offline intake, with no current target connection.
