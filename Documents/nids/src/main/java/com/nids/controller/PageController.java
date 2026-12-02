
package com.nids.controller;

import com.nids.model.Alert;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;
import com.nids.model.Device;
import com.nids.repository.ScanRepository;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Controller
public class PageController {

    private final ScanRepository scanRepository;

    public PageController(ScanRepository scanRepository) {
        this.scanRepository = scanRepository;
    }

    // Find Latest Scan
    private ScanResult getLatestScan() {

        return scanRepository.findAll()
                .stream()
                .filter(scan -> scan.getTimestamp() != null)
                .max((a, b) -> a.getTimestamp()
                        .compareTo(b.getTimestamp()))
                .orElse(null);
    }

    // Get Vulnerabilities Safely
    private List<Vulnerability> getVulnerabilities(ScanResult scan) {

        if (scan == null || scan.getVulnerabilities() == null) {
            return List.of();
        }

        return scan.getVulnerabilities();
    }

    // Dashboard Page
    @GetMapping("/")
    public String dashboard(Model model) {

        ScanResult latestScan = getLatestScan();

        if (latestScan == null) {
            return "no_data";
        }

        List<Vulnerability> vulnerabilities =
                getVulnerabilities(latestScan);

        List<Alert> alerts = latestScan.getAlerts() != null
                ? latestScan.getAlerts()
                : List.of();

        Map<String, Object> stats = new HashMap<>();

        long high = vulnerabilities.stream()
                .filter(v -> "HIGH".equalsIgnoreCase(v.getSeverity()))
                .count();

        long medium = vulnerabilities.stream()
                .filter(v -> "MEDIUM".equalsIgnoreCase(v.getSeverity()))
                .count();

        long low = vulnerabilities.stream()
                .filter(v -> "LOW".equalsIgnoreCase(v.getSeverity()))
                .count();

        stats.put("total_devices",
                latestScan.getDevices() == null
                ? 0 : latestScan.getDevices().size());

        stats.put("high_severity", high);
        stats.put("medium_severity", medium);
        stats.put("low_severity", low);
        stats.put("total_vulnerabilities", vulnerabilities.size());
        stats.put("total_alerts", alerts.size());
        stats.put("last_scan", latestScan.getTimestamp());

        model.addAttribute("stats", stats);
        model.addAttribute("devices", latestScan.getDevices());
        model.addAttribute("vulnerabilities", vulnerabilities);
        model.addAttribute("alerts", alerts);
        model.addAttribute("last_scan", latestScan.getTimestamp());

        return "dashboard";
    }

    // Scan Page
    @GetMapping("/scan")
    public String scanPage() {
        return "scan";
    }

    // Devices Page
    @GetMapping("/devices")
    public String devicesPage(Model model) {

        ScanResult latestScan = getLatestScan();

        if (latestScan == null) {
            return "no_data";
        }

        model.addAttribute("devices", latestScan.getDevices());

        return "devices";
    }

    // Vulnerabilities Page
    @GetMapping("/vulnerabilities")
    public String vulnerabilitiesPage(Model model) {

        ScanResult latestScan = getLatestScan();

        if (latestScan == null) {
            return "no_data";
        }

        List<Vulnerability> vulnerabilities =
                getVulnerabilities(latestScan);

        Map<String, List<Vulnerability>> vulnBySeverity =
                new HashMap<>();

        vulnBySeverity.put("HIGH", vulnerabilities.stream()
                .filter(v -> "HIGH".equalsIgnoreCase(v.getSeverity()))
                .toList());

        vulnBySeverity.put("MEDIUM", vulnerabilities.stream()
                .filter(v -> "MEDIUM".equalsIgnoreCase(v.getSeverity()))
                .toList());

        vulnBySeverity.put("LOW", vulnerabilities.stream()
                .filter(v -> "LOW".equalsIgnoreCase(v.getSeverity()))
                .toList());

        model.addAttribute("vulnBySeverity", vulnBySeverity);
        model.addAttribute("vulnerabilities", vulnerabilities);

        return "vulnerabilities";
    }

    // Alerts Page
    @GetMapping("/alerts")
    public String alertsPage(Model model) {

        ScanResult latestScan = getLatestScan();

        if (latestScan == null) {
            return "no_data";
        }

        List<Alert> alerts = latestScan.getAlerts() != null
                ? latestScan.getAlerts()
                : List.of();

        List<Map<String, Object>> alertList = new ArrayList<>();

        for (Alert alert : alerts) {

            Map<String, Object> alertData = new HashMap<>();

            alertData.put("type", alert.getAlertType());
            alertData.put("severity", alert.getSeverity());
            alertData.put("message", alert.getMessage());
            alertData.put("timestamp", alert.getTimestamp());

            alertList.add(alertData);
        }

        model.addAttribute("alerts", alertList);
        model.addAttribute("total_alerts", alertList.size());

        return "alerts";
    }

    // Monitoring Page
    @GetMapping("/monitoring")
    public String monitoringPage(Model model) {

        ScanResult latestScan = getLatestScan();

        int deviceCount = 0;
        int alertCount = 0;
        Object lastScan = null;

        if (latestScan != null) {

            deviceCount = latestScan.getDevices() != null
                    ? latestScan.getDevices().size()
                    : 0;

            alertCount = latestScan.getAlerts() != null
                    ? latestScan.getAlerts().size()
                    : 0;

            lastScan = latestScan.getTimestamp();
        }

        // Monitoring service will be connected separately.
        model.addAttribute("monitoring", false);
        model.addAttribute("scan_interval", 300);
        model.addAttribute("devices_count", deviceCount);
        model.addAttribute("total_alerts", alertCount);
        model.addAttribute("last_scan", lastScan);

        return "monitoring";
    }

    // AI Analysis Page
    @GetMapping("/ai-analysis")
    public String aiAnalysisPage(Model model) {

        ScanResult latestScan = getLatestScan();

        if (latestScan == null) {
            return "no_data";
        }

        List<Vulnerability> vulnerabilities =
                getVulnerabilities(latestScan);

        int deviceCount = latestScan.getDevices() != null
                ? latestScan.getDevices().size()
                : 0;

        long high = vulnerabilities.stream()
                .filter(v -> "HIGH".equalsIgnoreCase(v.getSeverity()))
                .count();

        long medium = vulnerabilities.stream()
                .filter(v -> "MEDIUM".equalsIgnoreCase(v.getSeverity()))
                .count();

        long low = vulnerabilities.stream()
                .filter(v -> "LOW".equalsIgnoreCase(v.getSeverity()))
                .count();

        int openPorts = 0;

        if (latestScan.getDevices() != null) {
            for (Device device : latestScan.getDevices().values()) {
                if (device.getPorts() != null) {
                    openPorts += device.getPorts().size();
                }
            }
        }

        // Calculate network risk score
        double riskScore = high * 10
                + medium * 5
                + low
                + Math.min(deviceCount * 0.5, 20)
                + openPorts * 0.1;

        riskScore = Math.min(riskScore, 100);

        String riskLevel;

        if (riskScore >= 70) {
            riskLevel = "HIGH";
        } else if (riskScore >= 40) {
            riskLevel = "MEDIUM";
        } else {
            riskLevel = "LOW";
        }

        // Network Summary
        Map<String, Object> networkSummary = new HashMap<>();

        networkSummary.put("totalDevices", deviceCount);
        networkSummary.put("totalVulnerabilities",
                vulnerabilities.size());
        networkSummary.put("highVulnerabilities", high);
        networkSummary.put("mediumVulnerabilities", medium);
        networkSummary.put("lowVulnerabilities", low);
        networkSummary.put("totalOpenPorts", openPorts);

        // Security Findings
        List<String> findings = new ArrayList<>();

        if (high > 0) {
            findings.add(high +
                    " high severity security findings detected.");
        }

        if (medium > 0) {
            findings.add(medium +
                    " medium severity security findings detected.");
        }

        if (low > 0) {
            findings.add(low +
                    " low severity security findings detected.");
        }

        if (deviceCount > 20) {
            findings.add(
                    "Large number of devices detected. "
                    + "Review network segmentation.");
        }

        if (findings.isEmpty()) {
            findings.add(
                    "No vulnerabilities were detected "
                    + "by the current scanner checks.");
        }

        // Security Recommendations
        List<String> recommendations = new ArrayList<>();

        for (Vulnerability vulnerability : vulnerabilities) {

            if (vulnerability.getRecommendation() != null
                    && !vulnerability.getRecommendation().isBlank()) {

                if (!recommendations.contains(
                        vulnerability.getRecommendation())) {

                    recommendations.add(
                            vulnerability.getRecommendation());
                }
            }
        }

        if (recommendations.isEmpty()) {
            recommendations.add(
                    "Continue regular network security scanning.");
            recommendations.add(
                    "Keep operating systems and network services updated.");
            recommendations.add(
                    "Restrict access to unnecessary open ports.");
        }

        // AI Analysis Result
        Map<String, Object> analysis = new HashMap<>();

        analysis.put("analysisMethod", "rule_based");
        analysis.put("riskScore", Math.round(riskScore * 100.0) / 100.0);
        analysis.put("riskLevel", riskLevel);
        analysis.put("networkSummary", networkSummary);
        analysis.put("aiAnalysis",
                "Rule-based network security assessment generated "
                + "from the latest saved network scan.");
        analysis.put("keyFindings", findings);
        analysis.put("immediateRisks", findings);
        analysis.put("recommendations", recommendations);
        analysis.put("timestamp", latestScan.getTimestamp());

        model.addAttribute("analysis", analysis);
        model.addAttribute("networkSummary", networkSummary);
        model.addAttribute("recommendations", recommendations);

        return "ai_analysis";
    }
}
