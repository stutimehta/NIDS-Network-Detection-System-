
package com.nids.controller;

import com.nids.model.Alert;
import com.nids.model.ScanResult;
import com.nids.model.Vulnerability;
import com.nids.repository.ScanRepository;

import org.springframework.data.domain.Sort;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api")
public class ScanHistoryController {

    private final ScanRepository scanRepository;

    public ScanHistoryController(ScanRepository scanRepository) {
        this.scanRepository = scanRepository;
    }

    // 1. Retrieve all saved scans with optional date filtering
    @GetMapping("/scans/history")
    public ResponseEntity<Map<String, Object>> getScanHistory(
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to) {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            List<ScanResult> scans = getFilteredScans(from, to);

            response.put("success", true);
            response.put("total_scans", scans.size());
            response.put("scans", scans);

            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {
            response.put("success", false);
            response.put("message", e.getMessage());
            return ResponseEntity.badRequest().body(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("message", "Unable to retrieve scan history.");
            return ResponseEntity.internalServerError().body(response);
        }
    }

    // 2. Retrieve the latest saved scan
    @GetMapping("/scans/latest")
    public ResponseEntity<?> getLatestScan() {
        try {
            List<ScanResult> scans = scanRepository.findAll(
                    Sort.by(Sort.Direction.DESC, "timestamp")
            );

            if (scans.isEmpty()) {
                return ResponseEntity.notFound().build();
            }

            return ResponseEntity.ok(scans.get(0));

        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(
                    Map.of("success", false,
                            "message", "Unable to retrieve latest scan.")
            );
        }
    }

    // 3. Retrieve a particular scan using its ID
    @GetMapping("/scans/{scanId}")
    public ResponseEntity<?> getScanById(
            @PathVariable String scanId) {

        try {
            Optional<ScanResult> scan =
                    scanRepository.findById(scanId);

            if (scan.isEmpty()) {
                return ResponseEntity.notFound().build();
            }

            return ResponseEntity.ok(scan.get());

        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(
                    Map.of("success", false,
                            "message", "Unable to retrieve scan details.")
            );
        }
    }

    // 4. Delete a particular scan using its ID
    @DeleteMapping("/scans/{scanId}")
    public ResponseEntity<Map<String, Object>> deleteScan(
            @PathVariable String scanId) {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            if (!scanRepository.existsById(scanId)) {
                response.put("success", false);
                response.put("message", "Scan record not found.");
                return ResponseEntity.status(404).body(response);
            }

            scanRepository.deleteById(scanId);

            response.put("success", true);
            response.put("message",
                    "Scan history record deleted successfully.");
            response.put("scan_id", scanId);

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("message", "Unable to delete scan record.");
            return ResponseEntity.internalServerError().body(response);
        }
    }

    // 5. Export scan and vulnerability details as CSV
    @GetMapping("/scans/export/csv")
    public ResponseEntity<byte[]> exportScansCsv(
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to) {

        try {
            List<ScanResult> scans = getFilteredScans(from, to);

            StringBuilder csv = new StringBuilder();

            csv.append(
                    "Scan ID,Timestamp,Network Range,Scan Type,"
                    + "Scan Source,Status,Device Count,"
                    + "Vulnerability Count,Alert Count,"
                    + "Device IP,Hostname,Vulnerability Type,"
                    + "Severity,Port,Service,Description,Recommendation\n"
            );

            for (ScanResult scan : scans) {

                List<Vulnerability> vulnerabilities =
                        scan.getVulnerabilities() == null
                                ? List.of()
                                : scan.getVulnerabilities();

                if (vulnerabilities.isEmpty()) {
                    appendCsvRow(csv, scan, null);
                } else {
                    for (Vulnerability vulnerability : vulnerabilities) {
                        appendCsvRow(csv, scan, vulnerability);
                    }
                }
            }

            byte[] file = csv.toString()
                    .getBytes(StandardCharsets.UTF_8);

            HttpHeaders headers = new HttpHeaders();

            headers.setContentType(
                    new MediaType("text", "csv", StandardCharsets.UTF_8)
            );

            headers.setContentDisposition(
                    ContentDisposition.attachment()
                            .filename("nids-scan-report.csv")
                            .build()
            );

            return ResponseEntity.ok()
                    .headers(headers)
                    .body(file);

        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest()
                    .body(e.getMessage().getBytes(StandardCharsets.UTF_8));

        } catch (Exception e) {
            return ResponseEntity.internalServerError()
                    .body("Unable to export CSV report."
                            .getBytes(StandardCharsets.UTF_8));
        }
    }

    // 6. Export complete scan records as JSON
    @GetMapping("/scans/export/json")
    public ResponseEntity<?> exportScansJson(
            @RequestParam(required = false) String from,
            @RequestParam(required = false) String to) {

        try {
            List<ScanResult> scans = getFilteredScans(from, to);

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);

            headers.setContentDisposition(
                    ContentDisposition.attachment()
                            .filename("nids-scan-report.json")
                            .build()
            );

            return ResponseEntity.ok()
                    .headers(headers)
                    .body(scans);

        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(
                    Map.of("success", false, "message", e.getMessage())
            );

        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(
                    Map.of("success", false,
                            "message", "Unable to export JSON report.")
            );
        }
    }

    // 7. Database statistics
    @GetMapping("/database/stats")
    public ResponseEntity<Map<String, Object>> getDatabaseStats() {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            List<ScanResult> scans = scanRepository.findAll(
                    Sort.by(Sort.Direction.DESC, "timestamp")
            );

            Set<String> uniqueDevices = new HashSet<>();

            long totalVulnerabilities = 0;
            long totalAlerts = 0;
            long unresolvedAlerts = 0;

            long highSeverity = 0;
            long mediumSeverity = 0;
            long lowSeverity = 0;

            Map<String, Long> scanSources = new LinkedHashMap<>();
            Map<String, Long> scanStatuses = new LinkedHashMap<>();

            for (ScanResult scan : scans) {

                if (scan.getDevices() != null) {
                    uniqueDevices.addAll(scan.getDevices().keySet());
                }

                if (scan.getVulnerabilities() != null) {
                    for (Vulnerability vulnerability
                            : scan.getVulnerabilities()) {

                        totalVulnerabilities++;

                        String severity = vulnerability.getSeverity();

                        if (severity != null) {
                            switch (severity.toUpperCase()) {
                                case "HIGH":
                                    highSeverity++;
                                    break;

                                case "MEDIUM":
                                    mediumSeverity++;
                                    break;

                                case "LOW":
                                    lowSeverity++;
                                    break;

                                default:
                                    break;
                            }
                        }
                    }
                }

                if (scan.getAlerts() != null) {
                    for (Alert alert : scan.getAlerts()) {
                        totalAlerts++;

                        if (!alert.isResolved()) {
                            unresolvedAlerts++;
                        }
                    }
                }

                String source = scan.getScanSource() == null
                        ? "UNKNOWN" : scan.getScanSource();

                String status = scan.getStatus() == null
                        ? "UNKNOWN" : scan.getStatus();

                scanSources.merge(source, 1L, Long::sum);
                scanStatuses.merge(status, 1L, Long::sum);
            }

            response.put("success", true);
            response.put("total_scans", scans.size());
            response.put("total_devices", uniqueDevices.size());
            response.put("total_vulnerabilities", totalVulnerabilities);

            response.put("high_severity", highSeverity);
            response.put("medium_severity", mediumSeverity);
            response.put("low_severity", lowSeverity);

            response.put("total_alerts", totalAlerts);
            response.put("unresolved_alerts", unresolvedAlerts);

            response.put("scan_sources", scanSources);
            response.put("scan_statuses", scanStatuses);

            response.put("latest_scan_timestamp",
                    scans.isEmpty() ? null : scans.get(0).getTimestamp());

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("message",
                    "Unable to retrieve database statistics.");

            return ResponseEntity.internalServerError().body(response);
        }
    }

    // 8. Preview or delete old scan records and old resolved alerts
    // Default retention period: 90 days
    // Preview: DELETE /api/scans/cleanup
    // Confirm: DELETE /api/scans/cleanup?confirm=true
    // Custom period: DELETE /api/scans/cleanup?days=60
    // Existing date option: DELETE /api/scans/cleanup?before=2026-10-01

    @DeleteMapping("/scans/cleanup")
    public ResponseEntity<Map<String, Object>> cleanupOldScans(
            @RequestParam(required = false) String before,
            @RequestParam(defaultValue = "90") int days,
            @RequestParam(defaultValue = "false") boolean confirm) {

        Map<String, Object> response = new LinkedHashMap<>();

        try {
            if (days < 1) {
                response.put("success", false);
                response.put("message", "Days must be at least 1.");
                return ResponseEntity.badRequest().body(response);
            }

            LocalDate cutoffDate = before != null
                    ? LocalDate.parse(before)
                    : LocalDate.now().minusDays(days);

            List<ScanResult> allScans = scanRepository.findAll();

            List<ScanResult> oldScans = allScans.stream()
                    .filter(scan -> {
                        LocalDate scanDate = getScanDate(scan);
                        return scanDate != null
                                && scanDate.isBefore(cutoffDate);
                    })
                    .collect(Collectors.toList());

            Set<String> oldScanIds = oldScans.stream()
                    .map(ScanResult::getId)
                    .collect(Collectors.toSet());

            long oldResolvedAlerts = 0;

            for (ScanResult scan : allScans) {

                if (oldScanIds.contains(scan.getId())
                        || scan.getAlerts() == null) {
                    continue;
                }

                for (Alert alert : scan.getAlerts()) {
                    LocalDate alertDate = getAlertDate(alert);

                    if (alert.isResolved()
                            && alertDate != null
                            && alertDate.isBefore(cutoffDate)) {
                        oldResolvedAlerts++;
                    }
                }
            }

            response.put("success", true);
            response.put("cutoff_date", cutoffDate.toString());
            response.put("old_scan_records", oldScans.size());
            response.put("old_resolved_alerts", oldResolvedAlerts);

            if (!confirm) {
                response.put("deleted", false);
                response.put("message",
                        "Preview only. Set confirm=true to delete old records.");

                return ResponseEntity.ok(response);
            }

            // Delete old scan records
            scanRepository.deleteAll(oldScans);

            // Delete only old resolved alerts from remaining scans
            long deletedResolvedAlerts = 0;

            for (ScanResult scan : allScans) {

                if (oldScanIds.contains(scan.getId())
                        || scan.getAlerts() == null) {
                    continue;
                }

                int previousSize = scan.getAlerts().size();

                scan.getAlerts().removeIf(alert -> {
                    LocalDate alertDate = getAlertDate(alert);

                    return alert.isResolved()
                            && alertDate != null
                            && alertDate.isBefore(cutoffDate);
                });

                int removed = previousSize - scan.getAlerts().size();

                if (removed > 0) {
                    deletedResolvedAlerts += removed;
                    scanRepository.save(scan);
                }
            }

            response.put("deleted", true);
            response.put("deleted_scans", oldScans.size());
            response.put("deleted_resolved_alerts", deletedResolvedAlerts);
            response.put("message",
                    "Old database records cleaned successfully.");

            return ResponseEntity.ok(response);

        } catch (Exception e) {
            response.put("success", false);
            response.put("message",
                    "Invalid date or unable to clean old database records.");

            return ResponseEntity.badRequest().body(response);
        }
    }

    // Get scans with optional date filtering
    private List<ScanResult> getFilteredScans(
            String from, String to) {

        List<ScanResult> scans = scanRepository.findAll(
                Sort.by(Sort.Direction.DESC, "timestamp")
        );

        LocalDate fromDate = from != null
                ? LocalDate.parse(from) : LocalDate.MIN;

        LocalDate toDate = to != null
                ? LocalDate.parse(to) : LocalDate.MAX;

        if (fromDate.isAfter(toDate)) {
            throw new IllegalArgumentException(
                    "Start date cannot be after end date."
            );
        }

        return scans.stream()
                .filter(scan -> {
                    LocalDate scanDate = getScanDate(scan);

                    return scanDate != null
                            && !scanDate.isBefore(fromDate)
                            && !scanDate.isAfter(toDate);
                })
                .collect(Collectors.toList());
    }

    // Safely extract date from scan timestamp
    private LocalDate getScanDate(ScanResult scan) {

        if (scan.getTimestamp() == null) {
            return null;
        }

        String timestamp = String.valueOf(scan.getTimestamp());

        if (timestamp.length() < 10) {
            return null;
        }

        try {
            return LocalDate.parse(timestamp.substring(0, 10));
        } catch (Exception e) {
            return null;
        }
    }

    // Safely extract date from alert timestamp
    private LocalDate getAlertDate(Alert alert) {

        if (alert.getTimestamp() == null) {
            return null;
        }

        String timestamp = String.valueOf(alert.getTimestamp());

        if (timestamp.length() < 10) {
            return null;
        }

        try {
            return LocalDate.parse(timestamp.substring(0, 10));
        } catch (Exception e) {
            return null;
        }
    }

    // Add one scan/vulnerability row to CSV
    private void appendCsvRow(
            StringBuilder csv,
            ScanResult scan,
            Vulnerability vulnerability) {

        csv.append(csvValue(scan.getId())).append(",");
        csv.append(csvValue(scan.getTimestamp())).append(",");
        csv.append(csvValue(scan.getNetworkRange())).append(",");
        csv.append(csvValue(scan.getScanType())).append(",");
        csv.append(csvValue(scan.getScanSource())).append(",");
        csv.append(csvValue(scan.getStatus())).append(",");
        csv.append(csvValue(scan.getDeviceCount())).append(",");
        csv.append(csvValue(scan.getVulnerabilityCount())).append(",");
        csv.append(csvValue(scan.getAlertCount())).append(",");

        if (vulnerability == null) {
            csv.append(",,,,,,,");
        } else {
            csv.append(csvValue(vulnerability.getIp())).append(",");
            csv.append(csvValue(vulnerability.getHostname())).append(",");
            csv.append(csvValue(vulnerability.getType())).append(",");
            csv.append(csvValue(vulnerability.getSeverity())).append(",");
            csv.append(csvValue(vulnerability.getPort())).append(",");
            csv.append(csvValue(vulnerability.getService())).append(",");
            csv.append(csvValue(vulnerability.getDescription())).append(",");
            csv.append(csvValue(vulnerability.getRecommendation()));
        }

        csv.append("\n");
    }

    // Escape CSV values safely
    private String csvValue(Object value) {

        if (value == null) {
            return "\"\"";
        }

        String text = String.valueOf(value);

        return "\"" + text.replace("\"", "\"\"") + "\"";
    }
}
