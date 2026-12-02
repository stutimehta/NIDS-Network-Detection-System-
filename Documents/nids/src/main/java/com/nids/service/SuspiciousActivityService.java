
package com.nids.service;

import com.nids.model.Device;
import com.nids.model.PortInfo;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;

import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class SuspiciousActivityService {

    // Compare previous and current network scans
    public List<String> detectSuspiciousActivity(
            ScanResult previousScan,
            ScanResult currentScan) {

        List<String> activities = new ArrayList<>();

        if (currentScan == null || currentScan.getDevices() == null) {
            return activities;
        }

        Map<String, Device> currentDevices =
                currentScan.getDevices();

        // First scan establishes the baseline
        if (previousScan == null
                || previousScan.getDevices() == null) {

            return activities;
        }

        Map<String, Device> previousDevices =
                previousScan.getDevices();

        // Check every currently discovered device
        for (Map.Entry<String, Device> entry :
                currentDevices.entrySet()) {

            String ip = entry.getKey();
            Device currentDevice = entry.getValue();

            if (currentDevice == null) {
                continue;
            }

            Device previousDevice = previousDevices.get(ip);

            // Detect newly discovered device
            if (previousDevice == null) {

                activities.add(
                        "NEW DEVICE: " + ip
                        + " appeared on the network."
                );

                continue;
            }

            // Detect MAC address changes
            String oldMac = previousDevice.getMacAddress();
            String newMac = currentDevice.getMacAddress();

            if (oldMac != null && newMac != null
                    && !oldMac.equalsIgnoreCase(newMac)) {

                activities.add(
                        "MAC ADDRESS CHANGE: Device " + ip
                        + " changed from " + oldMac
                        + " to " + newMac + "."
                );
            }

            // Detect operating system changes
            String oldOs = previousDevice.getOs();
            String newOs = currentDevice.getOs();

            if (oldOs != null && newOs != null
                    && !oldOs.equalsIgnoreCase(newOs)
                    && !"Unknown".equalsIgnoreCase(newOs)) {

                activities.add(
                        "OS CHANGE: Device " + ip
                        + " changed from " + oldOs
                        + " to " + newOs + "."
                );
            }

            // Detect newly opened ports
            Set<String> oldPorts = getOpenPorts(previousDevice);
            Set<String> newPorts = getOpenPorts(currentDevice);

            for (String port : newPorts) {

                if (!oldPorts.contains(port)) {

                    activities.add(
                            "NEW OPEN PORT: Device " + ip
                            + " has a newly detected port "
                            + port + "."
                    );
                }
            }
        }

        // Detect new high and critical vulnerabilities
        detectNewCriticalFindings(
                previousScan,
                currentScan,
                activities
        );

        return activities;
    }

    // Extract confirmed open ports with protocol
    private Set<String> getOpenPorts(Device device) {

        Set<String> ports = new HashSet<>();

        if (device == null || device.getPorts() == null) {
            return ports;
        }

        for (PortInfo port : device.getPorts()) {

            if (port == null
                    || port.getState() == null
                    || !port.getState().equalsIgnoreCase("OPEN")) {
                continue;
            }

            String protocol = port.getProtocol();

            if (protocol == null || protocol.isBlank()) {
                protocol = "TCP";
            }

            ports.add(
                    protocol.toUpperCase()
                    + ":" + port.getPort()
            );
        }

        return ports;
    }

    // Detect newly appearing HIGH and CRITICAL findings
    private void detectNewCriticalFindings(
            ScanResult previousScan,
            ScanResult currentScan,
            List<String> activities) {

        Set<String> previousFindings = new HashSet<>();

        if (previousScan.getVulnerabilities() != null) {

            for (Vulnerability vulnerability :
                    previousScan.getVulnerabilities()) {

                if (vulnerability != null) {
                    previousFindings.add(
                            getFindingKey(vulnerability)
                    );
                }
            }
        }

        if (currentScan.getVulnerabilities() == null) {
            return;
        }

        for (Vulnerability vulnerability :
                currentScan.getVulnerabilities()) {

            if (vulnerability == null
                    || vulnerability.getSeverity() == null) {
                continue;
            }

            String severity = vulnerability.getSeverity();

            if (!severity.equalsIgnoreCase("HIGH")
                    && !severity.equalsIgnoreCase("CRITICAL")) {
                continue;
            }

            String findingKey = getFindingKey(vulnerability);

            if (!previousFindings.contains(findingKey)) {

                activities.add(
                        "NEW SECURITY FINDING: "
                        + severity + " vulnerability detected on "
                        + vulnerability.getIp()
                        + ", port "
                        + vulnerability.getPort()
                        + "."
                );
            }
        }
    }

    // Create a unique key for each vulnerability
    private String getFindingKey(Vulnerability vulnerability) {

        return String.valueOf(vulnerability.getIp())
                + ":" + vulnerability.getPort()
                + ":" + String.valueOf(vulnerability.getType())
                + ":" + String.valueOf(vulnerability.getSeverity());
    }
}
