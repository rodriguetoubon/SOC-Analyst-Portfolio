# Scenario 05 – Suspicious Outbound Network Port Detection

## 1. Objective

Develop a Splunk detection rule to identify outbound network connections using destination ports outside the established SOC Home Lab baseline.

## 2. Log Source

- Windows Filtering Platform Security Events
- Windows Security Event ID: 5156
- Splunk Index: main

Event ID 5156 records network connections permitted by Windows Filtering Platform.

## 3. Detection Logic

The detection identifies outbound network events using destination ports that are not included in the established laboratory baseline.

### Established Port Baseline

53, 67, 80, 137, 443, 5353, 5355, 8000, 9997.

Port 0 is excluded and treated separately as a logging or data-quality anomaly.

### SPL Detection Query

```spl
index=main EventCode=5156 Direction="Outbound"
| where isnotnull(Destination_Port) AND Destination_Port!="0"
| where NOT Destination_Port IN ("53","67","80","137","443","5353","5355","8000","9997")
| stats count values(Destination_Address) as destinations
        values(Application_Name) as processes
        by Destination_Port
| sort - count
```

## 4. Alert Configuration

- Alert Name: SOC - Suspicious Outbound Network Port
- Alert Type: Scheduled
- Execution Frequency: Every minute
- Search Time Range: Last 5 minutes
- Trigger Condition: Number of results greater than 0
- Trigger Frequency: Once
- Severity: Medium
- Throttling: Enabled
- Suppression Period: 5 minutes

### Alert Triggered

![Suspicious outbound network port alert](../Screenshots/28-suspicious-outbound-network-port-alert.png)

## 5. Validation

A controlled PowerShell test was performed:

```powershell
Test-NetConnection 1.1.1.1 -Port 4444
```

The test generated a Windows Security Event ID 5156 that was collected and indexed by Splunk.

### Observed Results

- Destination IP: 1.1.1.1
- Destination Port: 4444
- Initiating Process: powershell.exe
- Direction: Outbound
- Source IP: 192.168.121.142
- TCP Test Result: Failed

Splunk successfully identified the destination port because it was outside the established port baseline and triggered the configured alert.

### Detection Result

![Suspicious outbound network port detection result](../Screenshots/29-suspicious-outbound-network-port-detection-result.png)

## 6. Investigation Conclusion

The detection rule and alert mechanism were successfully validated using a controlled laboratory test.

The observed activity was intentionally generated for testing purposes and was not evidence of a malicious connection.

Event ID 5156 confirms that Windows permitted the network activity at the filtering-platform level; it does not independently establish that the TCP connection succeeded.

## 7. Detection Limitations

A destination port outside the established baseline is considered suspicious and requires investigation. It does not automatically indicate malicious activity.

The port baseline is specific to this laboratory environment and should be reviewed and updated as legitimate network activity changes.

The current detection identifies deviations from the port baseline but does not independently establish malicious intent.
