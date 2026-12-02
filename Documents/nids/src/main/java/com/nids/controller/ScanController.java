
package com.nids.controller;

import com.nids.model.ScanResult;
import com.nids.service.ScanService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class ScanController {

    private static final Logger logger =
            LoggerFactory.getLogger(ScanController.class);

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    // Start Network Scan
    @PostMapping("/scan")
    public ResponseEntity<Map<String, Object>> scanNetwork(
            @RequestBody(required = false) Map<String, Object> request) {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            String networkRange = null;

            // Original Python defaults
            boolean detailed = false;
            boolean checkVulnerabilities = true;

            if (request != null) {

                // Read Network Range
                Object range = request.get("network_range");

                if (range instanceof String) {
                    String value = ((String) range).trim();

                    if (!value.isEmpty()) {
                        networkRange = value;
                    }
                }

                // Read Detailed Scan Option
                Object detailedOption = request.get("detailed");

                if (detailedOption instanceof Boolean) {
                    detailed = (Boolean) detailedOption;
                }

                // Read Vulnerability Scan Option
                Object vulnerabilities =
                        request.get("vulnerabilities");

                if (vulnerabilities instanceof Boolean) {
                    checkVulnerabilities =
                            (Boolean) vulnerabilities;
                }
            }

            logger.info(
                    "Starting network scan. Range: {}, Detailed: {}, Vulnerabilities: {}",
                    networkRange == null
                            ? "Automatic detection"
                            : networkRange,
                    detailed,
                    checkVulnerabilities
            );

            // Perform Network Scan
            ScanResult result = scanService.performScan(
                    networkRange,
                    checkVulnerabilities,
                    detailed
            );

            if (result == null) {
                throw new IllegalStateException(
                        "Scanner returned an empty result."
                );
            }

            response.put("success", true);
            response.put("message", "Network scan completed");
            response.put("devices_found", result.getDeviceCount());
            response.put(
                    "vulnerabilities_found",
                    result.getVulnerabilityCount()
            );
            response.put("scan_result", result);

            logger.info(
                    "Network scan completed. Devices: {}, Vulnerabilities: {}",
                    result.getDeviceCount(),
                    result.getVulnerabilityCount()
            );

            return ResponseEntity.ok(response);

        } catch (Exception e) {

            logger.error("Network scan failed", e);

            response.put("success", false);
            response.put(
                    "message",
                    e.getMessage() != null
                            ? e.getMessage()
                            : "Unknown network scanning error"
            );

            return ResponseEntity.status(
                    HttpStatus.INTERNAL_SERVER_ERROR
            ).body(response);
        }
    }

    // Check Java API
    @GetMapping("/test")
    public ResponseEntity<Map<String, Object>> testApi() {

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("success", true);
        response.put("message", "NIDS Java API is running");

        return ResponseEntity.ok(response);
    }
}
