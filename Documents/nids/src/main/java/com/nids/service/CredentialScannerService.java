
package com.nids.service;

import com.nids.model.Device;
import com.nids.model.PortInfo;
import com.nids.model.Vulnerability;

import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Locale;

@Service
public class CredentialScannerService {

    // Scan all discovered devices
    public List<Vulnerability> scanAllDevices(
            Map<String, Device> devices) {

        List<Vulnerability> vulnerabilities = new ArrayList<>();

        if (devices == null) {
            return vulnerabilities;
        }

        for (Device device : devices.values()) {

            if (device == null) {
                continue;
            }

            vulnerabilities.addAll(
                    scanDevice(device)
            );
        }

        return vulnerabilities;
    }

    // Check remote access and credential security exposure
    public List<Vulnerability> scanDevice(Device device) {

        List<Vulnerability> vulnerabilities = new ArrayList<>();

        if (device == null || device.getPorts() == null) {
            return vulnerabilities;
        }

        for (PortInfo portInfo : device.getPorts()) {

            if (portInfo == null
                    || portInfo.getState() == null
                    || !portInfo.getState().equalsIgnoreCase("OPEN")) {
                continue;
            }

            String protocol = portInfo.getProtocol();

            if (protocol == null || protocol.isBlank()) {
                protocol = "TCP";
            }

            protocol = protocol.toUpperCase(Locale.ROOT);

            if (!protocol.equals("TCP")) {
                continue;
            }

            int port = portInfo.getPort();

            switch (port) {

                case 21:
                    addFinding(
                            device,
                            portInfo,
                            "HIGH",
                            "FTP service exposed",
                            "FTP may transmit usernames and passwords "
                                    + "without encryption.",
                            "Disable FTP or replace it with SFTP or "
                                    + "another securely configured service.",
                            vulnerabilities
                    );
                    break;

                case 23:
                    addFinding(
                            device,
                            portInfo,
                            "HIGH",
                            "Telnet service exposed",
                            "Telnet does not provide encrypted "
                                    + "remote administration.",
                            "Disable Telnet and use SSH with strong "
                                    + "authentication.",
                            vulnerabilities
                    );
                    break;

                case 22:
                    addFinding(
                            device,
                            portInfo,
                            "MEDIUM",
                            "SSH remote access requires credential audit",
                            "SSH is reachable. Password strength and "
                                    + "authentication configuration have "
                                    + "not been verified by this scan.",
                            "Review SSH authentication, disable "
                                    + "password login where appropriate, "
                                    + "and use strong keys or MFA.",
                            vulnerabilities
                    );
                    break;

                default:
                    break;
            }
        }

        return vulnerabilities;
    }

    // Create vulnerability finding
    private void addFinding(
            Device device,
            PortInfo portInfo,
            String severity,
            String description,
            String reason,
            String recommendation,
            List<Vulnerability> vulnerabilities) {

        Vulnerability vulnerability = new Vulnerability();

        vulnerability.setType("Credential Security");
        vulnerability.setSeverity(severity);
        vulnerability.setDescription(description);
        vulnerability.setReason(reason);
        vulnerability.setRecommendation(recommendation);

        vulnerability.setIp(device.getIp());
        vulnerability.setHostname(device.getHostname());
        vulnerability.setPort(portInfo.getPort());
        vulnerability.setService(portInfo.getService());

        vulnerability.setScanTime(
                LocalDateTime.now().toString()
        );

        vulnerabilities.add(vulnerability);
    }
}
