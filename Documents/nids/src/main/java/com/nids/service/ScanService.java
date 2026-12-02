
package com.nids.service;

import com.nids.model.Device;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;
import com.nids.repository.ScanRepository;

import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Service
public class ScanService {

    private final NetworkScannerService networkScannerService;
    private final VulnerabilityScannerService vulnerabilityScannerService;
    private final CredentialScannerService credentialScannerService;
    private final ScanRepository scanRepository;

    public ScanService(
            NetworkScannerService networkScannerService,
            VulnerabilityScannerService vulnerabilityScannerService,
            CredentialScannerService credentialScannerService,
            ScanRepository scanRepository) {

        this.networkScannerService = networkScannerService;
        this.vulnerabilityScannerService = vulnerabilityScannerService;
        this.credentialScannerService = credentialScannerService;
        this.scanRepository = scanRepository;
    }

    public ScanResult performScan(
            String networkRange,
            boolean checkVulnerabilities,
            boolean detailed) {

        long startTime = System.currentTimeMillis();

        ScanResult result = new ScanResult();

        try {

            // Detect local network automatically
            if (networkRange == null || networkRange.isBlank()) {
                networkRange =
                        networkScannerService.getLocalNetworkRange();
            }

            if (networkRange == null || networkRange.isBlank()) {
                throw new IllegalStateException(
                        "Could not detect local network."
                );
            }

            // Step 1: Discover active devices
            Map<String, Device> devices =
                    networkScannerService.discoverDevices(networkRange);

            // Step 2: Perform detailed TCP and UDP scanning
            if (detailed && !devices.isEmpty()) {
                devices =
                        networkScannerService.scanAllDevices(devices);
            }

            // Step 3: Prepare combined vulnerability list
            List<Vulnerability> vulnerabilities =
                    new ArrayList<>();

            if (checkVulnerabilities && !devices.isEmpty()) {

                // Step 3A: Risky port and SSL/TLS detection
                List<Vulnerability> networkFindings =
                        vulnerabilityScannerService.scanAllDevices(devices);

                vulnerabilities.addAll(networkFindings);

                // Step 3B: Credential security checks
                List<Vulnerability> credentialFindings =
                        credentialScannerService.scanAllDevices(devices);

                vulnerabilities.addAll(credentialFindings);
            }

            // Step 4: Prepare scan result
            result.setTimestamp(LocalDateTime.now().toString());

            result.setNetworkRange(networkRange);

            result.setScanType(
                    detailed ? "DETAILED" : "QUICK"
            );

            result.setDevices(devices);

            result.setVulnerabilities(vulnerabilities);

            result.setStatus("COMPLETED");

            result.setScanDuration(
                    System.currentTimeMillis() - startTime
            );

            // Step 5: Save complete scan result in MongoDB
            return scanRepository.save(result);

        } catch (Exception e) {

            throw new RuntimeException(
                    "Network scan failed: " + e.getMessage(), e
            );
        }
    }

    // Get automatically detected network range
    public String getDetectedNetworkRange() {
        return networkScannerService.getLocalNetworkRange();
    }
}
