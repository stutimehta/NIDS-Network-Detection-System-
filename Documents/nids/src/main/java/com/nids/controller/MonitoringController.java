
package com.nids.controller;

import com.nids.model.ScanResult;
import com.nids.repository.ScanRepository;
import com.nids.service.MonitoringService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/monitoring")
public class MonitoringController {

    private static final Logger logger =
            LoggerFactory.getLogger(MonitoringController.class);

    private final MonitoringService monitoringService;
    private final ScanRepository scanRepository;

    public MonitoringController(
            MonitoringService monitoringService,
            ScanRepository scanRepository) {

        this.monitoringService = monitoringService;
        this.scanRepository = scanRepository;
    }

    /* ========================================
       HELPER: READ REQUEST VALUES
       Supports snake_case and camelCase
    ======================================== */

    private String getRequestValue(
            Map<String, Object> request,
            String snakeCase,
            String camelCase,
            String defaultValue) {

        Object value = request.get(snakeCase);

        if (value == null) {
            value = request.get(camelCase);
        }

        if (value == null) {
            return defaultValue;
        }

        String result = value.toString().trim();

        if (result.isBlank()
                || result.equalsIgnoreCase("null")
                || result.equalsIgnoreCase("undefined")) {

            return defaultValue;
        }

        return result;
    }

    /* ========================================
       STEP 1: START MONITORING
    ======================================== */

    @PostMapping("/start")
    public ResponseEntity<Map<String, Object>> startMonitoring(
            @RequestBody(required = false)
            Map<String, Object> request) {

        Map<String, Object> response = new HashMap<>();

        try {

            if (request == null) {
                request = new HashMap<>();
            }

            // Read network range in either JSON naming format.
            String networkRange = getRequestValue(
                    request,
                    "network_range",
                    "networkRange",
                    ""
            );

            // Read scan interval.
            String intervalValue = getRequestValue(
                    request,
                    "scan_interval",
                    "scanInterval",
                    "300"
            );

            int scanInterval = Integer.parseInt(intervalValue);

            // Read detailed scan option.
            String detailedValue = getRequestValue(
                    request,
                    "detailed_scan",
                    "detailedScan",
                    "false"
            );

            boolean detailedScan =
                    Boolean.parseBoolean(detailedValue);

            // Validate scan interval.
            if (scanInterval < 60) {

                response.put("success", false);
                response.put(
                        "message",
                        "Scan interval must be at least 60 seconds."
                );

                return ResponseEntity
                        .badRequest()
                        .body(response);
            }

            // Log actual values received from frontend.
            logger.info(
                    "Starting monitoring. Range: '{}', Interval: {}, Detailed: {}",
                    networkRange,
                    scanInterval,
                    detailedScan
            );

            // Start monitoring.
            String message = monitoringService.startMonitoring(
                    networkRange,
                    scanInterval,
                    detailedScan
            );

            response.put("success", true);
            response.put("message", message);
            response.put("network_range", networkRange);
            response.put("scan_interval", scanInterval);
            response.put("detailed_scan", detailedScan);

            return ResponseEntity.ok(response);

        } catch (NumberFormatException e) {

            response.put("success", false);
            response.put(
                    "message",
                    "Invalid scan interval. Enter a valid number."
            );

            return ResponseEntity
                    .badRequest()
                    .body(response);

        } catch (Exception e) {

            logger.error("Failed to start monitoring.", e);

            response.put("success", false);
            response.put(
                    "message",
                    "Unable to start monitoring: " + e.getMessage()
            );

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(response);
        }
    }

    /* ========================================
       STEP 2: STOP MONITORING
    ======================================== */

    @PostMapping("/stop")
    public ResponseEntity<Map<String, Object>> stopMonitoring() {

        Map<String, Object> response = new HashMap<>();

        try {

            logger.info("Stopping network monitoring.");

            String message = monitoringService.stopMonitoring();

            response.put("success", true);
            response.put("message", message);

            return ResponseEntity.ok(response);

        } catch (Exception e) {

            logger.error("Failed to stop monitoring.", e);

            response.put("success", false);
            response.put(
                    "message",
                    "Unable to stop monitoring: " + e.getMessage()
            );

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(response);
        }
    }

    /* ========================================
       STEP 3: GET MONITORING STATUS
    ======================================== */

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getMonitoringStatus() {

        try {

            logger.info("Monitoring status requested.");

            Map<String, Object> status =
                    monitoringService.getMonitoringStatus();

            if (status == null) {

                return ResponseEntity
                        .status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body(Map.of(
                                "success", false,
                                "message",
                                "Monitoring status is unavailable."
                        ));
            }

            return ResponseEntity.ok(status);

        } catch (Exception e) {

            logger.error("Unable to retrieve monitoring status.", e);

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of(
                            "success", false,
                            "message",
                            "Unable to retrieve monitoring status."
                    ));
        }
    }

    /* ========================================
       STEP 4: GET MONITORING LOGS
       Only automatic monitoring scans
    ======================================== */

    @GetMapping("/logs")
    public ResponseEntity<List<Map<String, Object>>> getMonitoringLogs() {

        try {

            logger.info("Fetching monitoring logs.");

            List<ScanResult> scans = scanRepository.findAll();

            List<Map<String, Object>> logs = new ArrayList<>();

            if (scans == null || scans.isEmpty()) {
                return ResponseEntity.ok(logs);
            }

            scans.stream()

                    // Include only automatic monitoring scans.
                    .filter(scan ->
                            scan != null
                                    && "MONITORING".equalsIgnoreCase(
                                            scan.getScanSource()
                                    )
                    )

                    // Ignore records without timestamps.
                    .filter(scan ->
                            scan.getTimestamp() != null
                    )

                    // Latest scans first.
                    .sorted(
                            Comparator.comparing(
                                    ScanResult::getTimestamp
                            ).reversed()
                    )

                    // Display latest 20 records.
                    .limit(20)

                    .forEach(scan -> {

                        Map<String, Object> log =
                                new HashMap<>();

                        int deviceCount =
                                scan.getDevices() != null
                                        ? scan.getDevices().size()
                                        : 0;

                        int alertCount =
                                scan.getAlerts() != null
                                        ? scan.getAlerts().size()
                                        : 0;

                        log.put("type", "SCAN_COMPLETED");
                        log.put("category", "monitoring");
                        log.put("scan_source", scan.getScanSource());
                        log.put("scan_type", scan.getScanType());
                        log.put("timestamp", scan.getTimestamp());

                        log.put("device_count", deviceCount);
                        log.put("alert_count", alertCount);

                        log.put(
                                "message",
                                "Automatic network monitoring completed. "
                                        + "Devices found: "
                                        + deviceCount
                                        + ", Alerts generated: "
                                        + alertCount
                        );

                        logs.add(log);
                    });

            logger.info(
                    "Monitoring logs retrieved. Total records: {}",
                    logs.size()
            );

            return ResponseEntity.ok(logs);

        } catch (Exception e) {

            logger.error("Failed to retrieve monitoring logs.", e);

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(new ArrayList<>());
        }
    }
}
