
package com.nids.controller;

import com.nids.model.Alert;
import com.nids.model.ScanResult;
import com.nids.repository.ScanRepository;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final ScanRepository scanRepository;

    public AlertController(ScanRepository scanRepository) {
        this.scanRepository = scanRepository;
    }

    // Get alerts from the latest scan
    @GetMapping("/latest")
    public List<Alert> getLatestAlerts() {

        ScanResult latestScan = scanRepository.findAll()
                .stream()
                .filter(scan -> scan.getTimestamp() != null)
                .max(Comparator.comparing(ScanResult::getTimestamp))
                .orElse(null);

        if (latestScan == null || latestScan.getAlerts() == null) {
            return List.of();
        }

        return latestScan.getAlerts();
    }

    // Get all unresolved alerts
    @GetMapping("/active")
    public List<Alert> getActiveAlerts() {

        return getAllAlerts().stream()
                .filter(alert -> !alert.isResolved())
                .toList();
    }

    // Get complete alert history
    @GetMapping("/history")
    public ResponseEntity<Map<String, Object>> getAlertHistory() {

        List<Alert> alerts = getAllAlerts();

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("success", true);
        response.put("total_alerts", alerts.size());
        response.put("alerts", alerts);

        return ResponseEntity.ok(response);
    }

    // Get acknowledged alerts
    @GetMapping("/acknowledged")
    public ResponseEntity<Map<String, Object>> getAcknowledgedAlerts() {

        List<Alert> alerts = getAllAlerts().stream()
                .filter(Alert::isAcknowledged)
                .toList();

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("success", true);
        response.put("total", alerts.size());
        response.put("alerts", alerts);

        return ResponseEntity.ok(response);
    }

    // Get resolved alerts
    @GetMapping("/resolved")
    public ResponseEntity<Map<String, Object>> getResolvedAlerts() {

        List<Alert> alerts = getAllAlerts().stream()
                .filter(Alert::isResolved)
                .toList();

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("success", true);
        response.put("total", alerts.size());
        response.put("alerts", alerts);

        return ResponseEntity.ok(response);
    }

    // Get alert statistics
    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> getAlertSummary() {

        List<Alert> alerts = getAllAlerts();

        long active = alerts.stream()
                .filter(alert -> !alert.isResolved())
                .count();

        long acknowledged = alerts.stream()
                .filter(Alert::isAcknowledged)
                .count();

        long resolved = alerts.stream()
                .filter(Alert::isResolved)
                .count();

        Map<String, Long> severityCounts = new LinkedHashMap<>();

        severityCounts.put("CRITICAL", 0L);
        severityCounts.put("HIGH", 0L);
        severityCounts.put("MEDIUM", 0L);
        severityCounts.put("LOW", 0L);
        severityCounts.put("UNKNOWN", 0L);

        for (Alert alert : alerts) {

            String severity = alert.getSeverity();

            if (severity == null || severity.isBlank()) {
                severity = "UNKNOWN";
            } else {
                severity = severity.trim().toUpperCase();
            }

            severityCounts.merge(
                    severityCounts.containsKey(severity)
                            ? severity : "UNKNOWN",
                    1L,
                    Long::sum
            );
        }

        Map<String, Object> response = new LinkedHashMap<>();

        response.put("success", true);
        response.put("total_alerts", alerts.size());
        response.put("active_alerts", active);
        response.put("acknowledged_alerts", acknowledged);
        response.put("resolved_alerts", resolved);
        response.put("severity_counts", severityCounts);

        return ResponseEntity.ok(response);
    }

    // Acknowledge an alert
    @PutMapping("/{alertId}/acknowledge")
    public ResponseEntity<Map<String, Object>> acknowledgeAlert(
            @PathVariable String alertId) {

        return updateAlertStatus(alertId, "ACKNOWLEDGED");
    }

    // Resolve an alert
    @PutMapping("/{alertId}/resolve")
    public ResponseEntity<Map<String, Object>> resolveAlert(
            @PathVariable String alertId) {

        return updateAlertStatus(alertId, "RESOLVED");
    }

    // Get all alerts from all saved scans
    private List<Alert> getAllAlerts() {

        List<Alert> allAlerts = new ArrayList<>();

        List<ScanResult> scans = scanRepository.findAll();

        for (ScanResult scan : scans) {

            if (scan.getAlerts() == null) {
                continue;
            }

            for (Alert alert : scan.getAlerts()) {

                if (alert != null) {
                    allAlerts.add(alert);
                }
            }
        }

        allAlerts.sort(
                Comparator.comparing(
                        Alert::getTimestamp,
                        Comparator.nullsLast(Comparator.reverseOrder())
                )
        );

        return allAlerts;
    }

    // Find alert, update status and save its scan record
    private ResponseEntity<Map<String, Object>> updateAlertStatus(
            String alertId,
            String action) {

        Map<String, Object> response = new LinkedHashMap<>();

        if (alertId == null || alertId.isBlank()) {

            response.put("success", false);
            response.put("message", "Alert ID is required.");

            return ResponseEntity.badRequest().body(response);
        }

        List<ScanResult> scans = scanRepository.findAll();

        for (ScanResult scan : scans) {

            if (scan.getAlerts() == null) {
                continue;
            }

            for (Alert alert : scan.getAlerts()) {

                if (alert != null && alertId.equals(alert.getId())) {

                    if ("ACKNOWLEDGED".equals(action)) {

                        alert.setAcknowledged(true);

                    } else if ("RESOLVED".equals(action)) {

                        alert.setAcknowledged(true);
                        alert.setResolved(true);
                    }

                    scanRepository.save(scan);

                    response.put("success", true);
                    response.put("message",
                            "Alert " + action.toLowerCase()
                                    + " successfully.");
                    response.put("alert", alert);

                    return ResponseEntity.ok(response);
                }
            }
        }

        response.put("success", false);
        response.put("message", "Alert not found.");

        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(response);
    }
}
