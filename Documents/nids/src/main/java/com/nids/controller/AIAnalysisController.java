
package com.nids.controller;

import com.nids.model.Device;
import com.nids.model.PortInfo;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;

import com.nids.repository.ScanRepository;
import com.nids.service.GeminiAIService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/ai-analysis")
public class AIAnalysisController {

    private static final Logger logger =
            LoggerFactory.getLogger(AIAnalysisController.class);

    private final ScanRepository scanRepository;
    private final GeminiAIService geminiAIService;

    public AIAnalysisController(
            ScanRepository scanRepository,
            GeminiAIService geminiAIService) {

        this.scanRepository = scanRepository;
        this.geminiAIService = geminiAIService;
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> analyzeNetwork() {

        logger.info("AI Analysis API request received.");

        try {

            // STEP 1: GET LATEST NETWORK SCAN

            ScanResult latestScan = scanRepository.findAll()
                    .stream()
                    .filter(scan -> scan.getTimestamp() != null)
                    .max((a, b) ->
                            a.getTimestamp().compareTo(b.getTimestamp())
                    )
                    .orElse(null);

            if (latestScan == null) {

                return ResponseEntity
                        .status(HttpStatus.NOT_FOUND)
                        .body(Map.of(
                                "success", false,
                                "message",
                                "No network scan data available. Please run a network scan first."
                        ));
            }

            // STEP 2: GET DEVICES AND VULNERABILITIES

            List<Vulnerability> vulnerabilities =
                    latestScan.getVulnerabilities() != null
                            ? latestScan.getVulnerabilities()
                            : List.of();

            Map<String, Device> devices =
                    latestScan.getDevices() != null
                            ? latestScan.getDevices()
                            : Map.of();

            long high = 0;
            long medium = 0;
            long low = 0;

            int openPorts = 0;

            StringBuilder networkData = new StringBuilder();

            networkData.append("NETWORK SECURITY SCAN\n");

            networkData.append("Network Range: ")
                    .append(latestScan.getNetworkRange())
                    .append("\n");

            networkData.append("Total Devices: ")
                    .append(devices.size())
                    .append("\n");

            // STEP 3: PREPARE DEVICE INFORMATION

            for (Map.Entry<String, Device> entry :
                    devices.entrySet()) {

                Device device = entry.getValue();

                if (device == null) {
                    continue;
                }

                networkData.append("\nDevice IP: ")
                        .append(entry.getKey())
                        .append("\n");

                networkData.append("Hostname: ")
                        .append(device.getHostname())
                        .append("\n");

                networkData.append("Operating System: ")
                        .append(device.getOs())
                        .append("\n");

                if (device.getPorts() != null) {

                    for (PortInfo port : device.getPorts()) {

                        if (port == null) {
                            continue;
                        }

                        openPorts++;

                        networkData.append("Open Port: ")
                                .append(port.getPort())
                                .append(" | Service: ")
                                .append(port.getService())
                                .append("\n");
                    }
                }
            }

            // STEP 4: PREPARE VULNERABILITY INFORMATION

            networkData.append("\nVULNERABILITY FINDINGS\n");

            for (Vulnerability vulnerability : vulnerabilities) {

                if (vulnerability == null) {
                    continue;
                }

                String severity = vulnerability.getSeverity();

                if ("HIGH".equalsIgnoreCase(severity)) {
                    high++;
                } else if ("MEDIUM".equalsIgnoreCase(severity)) {
                    medium++;
                } else if ("LOW".equalsIgnoreCase(severity)) {
                    low++;
                }

                networkData.append("\nSeverity: ")
                        .append(severity);

                networkData.append("\nType: ")
                        .append(vulnerability.getType());

                networkData.append("\nIP: ")
                        .append(vulnerability.getIp());

                networkData.append("\nDescription: ")
                        .append(vulnerability.getDescription());

                networkData.append("\nRecommendation: ")
                        .append(vulnerability.getRecommendation());

                networkData.append("\n");
            }

            logger.info(
                    "Network data prepared. Devices: {}, High: {}, Medium: {}, Low: {}, Open ports: {}",
                    devices.size(),
                    high,
                    medium,
                    low,
                    openPorts
            );

            // STEP 5: FACTUAL NETWORK SUMMARY

            Map<String, Object> networkSummary =
                    new HashMap<>();

            networkSummary.put(
                    "totalDevices",
                    devices.size()
            );

            networkSummary.put(
                    "totalVulnerabilities",
                    vulnerabilities.size()
            );

            networkSummary.put(
                    "highVulnerabilities",
                    high
            );

            networkSummary.put(
                    "mediumVulnerabilities",
                    medium
            );

            networkSummary.put(
                    "lowVulnerabilities",
                    low
            );

            networkSummary.put(
                    "totalOpenPorts",
                    openPorts
            );

            // STEP 6: SEND SCAN DATA TO GEMINI AI

            logger.info(
                    "Sending network data to Google Gemini AI."
            );

            Map<String, Object> ai =
                    geminiAIService.analyzeNetwork(
                            networkData.toString()
                    );

            // STEP 7: BUILD RESPONSE

            Map<String, Object> response =
                    new HashMap<>();

            response.put("success", true);

            response.put("analysisMethod", "ai");

            response.put(
                    "networkSummary",
                    networkSummary
            );

            // AI-generated risk assessment

            response.put(
                    "riskScore",
                    ai.get("riskScore")
            );

            response.put(
                    "riskLevel",
                    ai.get("riskLevel")
            );

            response.put(
                    "aiAnalysis",
                    ai.get("securityAssessment")
            );

            response.put(
                    "securityAssessment",
                    ai.get("securityAssessment")
            );

            // AI-generated findings

            response.put(
                    "keyFindings",
                    ai.get("keyFindings")
            );

            response.put(
                    "immediateRisks",
                    ai.get("immediateRisks")
            );

            response.put(
                    "topologyInsights",
                    ai.get("topologyInsights")
            );

            response.put(
                    "recommendations",
                    ai.get("recommendations")
            );

            response.put(
                    "complianceConsiderations",
                    ai.get("complianceConsiderations")
            );

            response.put(
                    "timestamp",
                    latestScan.getTimestamp()
            );

            logger.info(
                    "Gemini AI analysis response generated successfully."
            );

            return ResponseEntity.ok(response);

        } catch (Exception e) {

            // NO RULE-BASED FALLBACK

            logger.error(
                    "Google Gemini AI analysis failed.",
                    e
            );

            return ResponseEntity
                    .status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(Map.of(
                            "success", false,
                            "message",
                            "Google Gemini AI analysis failed. Check the API key, internet connection, model configuration and quota. No rule-based report was generated."
                    ));
        }
    }
}
