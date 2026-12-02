
package com.nids.service;

import com.nids.model.Alert;
import com.nids.model.Device;
import com.nids.model.ScanResult;
import com.nids.repository.ScanRepository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

@Service
public class MonitoringService {

    private static final Logger logger =
            LoggerFactory.getLogger(MonitoringService.class);

    private final ScanService scanService;
    private final ScanRepository scanRepository;
    private final SuspiciousActivityService suspiciousActivityService;

    private ScheduledExecutorService scheduler;
    private ScheduledFuture<?> monitoringTask;

    private volatile boolean monitoring = false;
    private volatile int scanInterval = 300;
    private volatile String networkRange = "";
    private volatile String lastMonitoringError = null;

    // Previous successful monitoring scan
    private volatile ScanResult previousScan = null;

    // Devices discovered during this monitoring session
    private final Set<String> knownDeviceIps = new HashSet<>();

    // Consecutive scans in which each device is missing
    private final Map<String, Integer> missingDeviceCounts =
            new HashMap<>();

    // Prevent repeated offline alerts
    private final Set<String> offlineAlertedDevices =
            new HashSet<>();

    public MonitoringService(
            ScanService scanService,
            ScanRepository scanRepository,
            SuspiciousActivityService suspiciousActivityService) {

        this.scanService = scanService;
        this.scanRepository = scanRepository;
        this.suspiciousActivityService = suspiciousActivityService;
    }

    /* ========================================
       STEP 1: START MONITORING
    ======================================== */

    public synchronized String startMonitoring(
            String networkRange,
            int scanInterval,
            boolean detailedScan) {

        if (monitoring) {
            return "Monitoring is already running.";
        }

        if (scanInterval < 60) {
            return "Scan interval must be at least 60 seconds.";
        }

        this.networkRange =
                networkRange == null ? "" : networkRange.trim();

        this.scanInterval = scanInterval;

        // Reset baseline for a new monitoring session
        previousScan = null;
        lastMonitoringError = null;

        knownDeviceIps.clear();
        missingDeviceCounts.clear();
        offlineAlertedDevices.clear();

        scheduler = Executors.newSingleThreadScheduledExecutor();

        monitoring = true;

        monitoringTask = scheduler.scheduleAtFixedRate(
                () -> performMonitoringScan(detailedScan),
                0,
                scanInterval,
                TimeUnit.SECONDS
        );

        logger.info(
                "Network monitoring started. Range: {}, Interval: {} seconds",
                this.networkRange,
                this.scanInterval
        );

        return "Network monitoring started successfully.";
    }

    /* ========================================
       STEP 2: STOP MONITORING
    ======================================== */

    public synchronized String stopMonitoring() {

        monitoring = false;

        if (monitoringTask != null) {
            monitoringTask.cancel(false);
            monitoringTask = null;
        }

        if (scheduler != null) {
            scheduler.shutdown();
            scheduler = null;
        }

        logger.info("Network monitoring stopped.");

        return "Network monitoring stopped.";
    }

    /* ========================================
       STEP 3: PERFORM AUTOMATIC NETWORK SCAN
    ======================================== */

    private synchronized void performMonitoringScan(
            boolean detailedScan) {

        if (!monitoring) {
            return;
        }

        try {

            logger.info(
                    "Starting automatic network monitoring scan."
            );

            // Perform network scan
            ScanResult scanResult = scanService.performScan(
                    networkRange,
                    detailedScan,
                    detailedScan
            );

            if (scanResult == null) {

                lastMonitoringError =
                        "Monitoring scan returned no result.";

                logger.warn(lastMonitoringError);

                return;
            }

            if (scanResult.getDevices() == null) {

                lastMonitoringError =
                        "Monitoring scan returned no device data.";

                logger.warn(lastMonitoringError);

                return;
            }

            // Mark this as an automatic monitoring scan
            scanResult.setScanSource("MONITORING");

            List<Alert> alerts = new ArrayList<>();

            Map<String, Device> currentDevices =
                    scanResult.getDevices();

            // First scan establishes baseline
            if (previousScan == null) {

                knownDeviceIps.addAll(currentDevices.keySet());

                logger.info(
                        "Monitoring baseline established with {} devices.",
                        knownDeviceIps.size()
                );

            } else {

                // Detect suspicious network changes
                List<String> activities =
                        suspiciousActivityService.detectSuspiciousActivity(
                                previousScan,
                                scanResult
                        );

                if (activities == null) {
                    activities = new ArrayList<>();
                }

                // Detect devices missing in consecutive scans
                activities.addAll(
                        detectConfirmedOfflineDevices(currentDevices)
                );

                // Convert activities into alert records
                for (String activity : activities) {

                    Alert alert =
                            convertActivityToAlert(activity);

                    if (alert != null) {
                        alerts.add(alert);
                    }
                }
            }

            // Attach alerts to current scan
            scanResult.setAlerts(alerts);

            // Save monitoring scan and its alerts to MongoDB
            ScanResult savedScan =
                    scanRepository.save(scanResult);

            // Update previous scan only after successful save
            previousScan = savedScan;

            lastMonitoringError = null;

            int deviceCount = currentDevices.size();

            logger.info(
                    "Automatic monitoring completed. Devices: {}, New alerts: {}",
                    deviceCount,
                    alerts.size()
            );

        } catch (Exception e) {

            lastMonitoringError = e.getMessage();

            logger.error(
                    "Monitoring scan failed: {}",
                    e.getMessage(),
                    e
            );
        }
    }

    /* ========================================
       STEP 4: DETECT OFFLINE DEVICES
    ======================================== */

    private List<String> detectConfirmedOfflineDevices(
            Map<String, Device> currentDevices) {

        List<String> activities = new ArrayList<>();

        // Check previously discovered devices
        for (String knownIp : new HashSet<>(knownDeviceIps)) {

            if (currentDevices.containsKey(knownIp)) {

                // Device has returned
                missingDeviceCounts.remove(knownIp);
                offlineAlertedDevices.remove(knownIp);

            } else {

                // Device is missing in this scan
                int missingCount =
                        missingDeviceCounts.getOrDefault(knownIp, 0) + 1;

                missingDeviceCounts.put(
                        knownIp,
                        missingCount
                );

                logger.info(
                        "Device {} missing in {} consecutive monitoring scan(s).",
                        knownIp,
                        missingCount
                );

                // Generate one alert after two consecutive misses
                if (missingCount >= 2
                        && !offlineAlertedDevices.contains(knownIp)) {

                    activities.add(
                            "DEVICE NOT DETECTED: Previously discovered "
                                    + "device " + knownIp
                                    + " was missing in two consecutive monitoring scans."
                    );

                    offlineAlertedDevices.add(knownIp);
                }
            }
        }

        // Remember newly discovered devices
        knownDeviceIps.addAll(currentDevices.keySet());

        return activities;
    }

    /* ========================================
       STEP 5: CONVERT ACTIVITY INTO ALERT
    ======================================== */

    private Alert convertActivityToAlert(String activity) {

        if (activity == null || activity.isBlank()) {
            return null;
        }

        String upperActivity = activity.toUpperCase();

        String alertType;
        String severity = "MEDIUM";

        if (upperActivity.startsWith("NEW DEVICE")) {

            alertType = "NEW_DEVICE";
            severity = "MEDIUM";

        } else if (upperActivity.startsWith("DEVICE NOT DETECTED")) {

            alertType = "DEVICE_OFFLINE";
            severity = "LOW";

        } else if (upperActivity.startsWith("MAC ADDRESS CHANGE")) {

            alertType = "MAC_ADDRESS_CHANGED";
            severity = "HIGH";

        } else if (upperActivity.startsWith("OS CHANGE")) {

            alertType = "OS_CHANGED";
            severity = "MEDIUM";

        } else if (upperActivity.startsWith("NEW OPEN PORT")) {

            alertType = "NEW_PORTS";
            severity = "MEDIUM";

        } else if (upperActivity.startsWith("NEW SECURITY FINDING")) {

            alertType = "HIGH_RISK_VULNERABILITY";

            if (upperActivity.contains("CRITICAL")) {
                severity = "CRITICAL";
            } else {
                severity = "HIGH";
            }

        } else {

            alertType = "SUSPICIOUS_ACTIVITY";
            severity = "MEDIUM";
        }

        Alert alert = new Alert();

        alert.setAlertType(alertType);
        alert.setSeverity(severity);
        alert.setMessage(activity);
        alert.setDeviceIp(extractIpAddress(activity));
        alert.setTimestamp(LocalDateTime.now().toString());
        alert.setAcknowledged(false);
        alert.setResolved(false);

        return alert;
    }

    /* ========================================
       STEP 6: EXTRACT IP ADDRESS
    ======================================== */

    private String extractIpAddress(String message) {

        if (message == null) {
            return null;
        }

        java.util.regex.Matcher matcher =
                java.util.regex.Pattern.compile(
                        "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"
                ).matcher(message);

        if (matcher.find()) {
            return matcher.group();
        }

        return null;
    }

    /* ========================================
       STEP 7: GET MONITORING STATUS
    ======================================== */

    public synchronized Map<String, Object> getMonitoringStatus() {

        Map<String, Object> status = new HashMap<>();

        status.put("monitoring", monitoring);
        status.put("scan_interval", scanInterval);
        status.put("network_range", networkRange);

        // Devices in the latest successful monitoring scan
        int deviceCount =
                previousScan != null
                        && previousScan.getDevices() != null
                        ? previousScan.getDevices().size()
                        : 0;

        status.put("devices_count", deviceCount);

        // Number of unique devices discovered in this session
        status.put(
                "known_devices_count",
                knownDeviceIps.size()
        );

        status.put("last_error", lastMonitoringError);

        // Retrieve saved monitoring scans
        List<ScanResult> monitoringScans =
                scanRepository.findAll()
                        .stream()
                        .filter(scan ->
                                scan != null
                                        && "MONITORING".equalsIgnoreCase(
                                                scan.getScanSource()
                                        )
                        )
                        .toList();

        // Find latest monitoring scan
        ScanResult latestScan =
                monitoringScans.stream()
                        .filter(scan -> scan.getTimestamp() != null)
                        .max((a, b) ->
                                a.getTimestamp().compareTo(b.getTimestamp())
                        )
                        .orElse(null);

        // Count all historical alerts across monitoring scans
        int totalAlerts =
                monitoringScans.stream()
                        .filter(scan -> scan.getAlerts() != null)
                        .mapToInt(scan -> scan.getAlerts().size())
                        .sum();

        // Count alerts generated in the latest scan only
        int latestScanAlerts =
                latestScan != null
                        && latestScan.getAlerts() != null
                        ? latestScan.getAlerts().size()
                        : 0;

        // Monitoring status response
        status.put("total_alerts", totalAlerts);
        status.put("latest_scan_alerts", latestScanAlerts);

        status.put(
                "last_scan",
                latestScan != null
                        ? latestScan.getTimestamp()
                        : null
        );

        status.put(
                "latest_scan_devices",
                latestScan != null
                        && latestScan.getDevices() != null
                        ? latestScan.getDevices().size()
                        : 0
        );

        logger.info(
                "Monitoring status requested. Running: {}, Total historical alerts: {}, Latest scan alerts: {}, Devices: {}",
                monitoring,
                totalAlerts,
                latestScanAlerts,
                deviceCount
        );

        return status;
    }
}
