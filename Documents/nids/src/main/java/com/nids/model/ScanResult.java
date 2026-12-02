
package com.nids.model;

import java.util.LinkedHashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class ScanResult {

    private String id;
    private String timestamp;
    private String networkRange;
    private String scanType;

    // Identifies manual scans and automatic monitoring scans
    private String scanSource = "MANUAL";

    private Map<String, Device> devices;
    private List<Vulnerability> vulnerabilities;
    private List<Alert> alerts;
    private Map<String, Object> changes;

    private long scanDuration;
    private String status;

    public ScanResult() {
        this.devices = new LinkedHashMap<>();
        this.vulnerabilities = new ArrayList<>();
        this.alerts = new ArrayList<>();
        this.changes = new LinkedHashMap<>();
        this.status = "COMPLETED";
        this.scanSource = "MANUAL";
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(String timestamp) {
        this.timestamp = timestamp;
    }

    public String getNetworkRange() {
        return networkRange;
    }

    public void setNetworkRange(String networkRange) {
        this.networkRange = networkRange;
    }

    public String getScanType() {
        return scanType;
    }

    public void setScanType(String scanType) {
        this.scanType = scanType;
    }

    public String getScanSource() {
        return scanSource;
    }

    public void setScanSource(String scanSource) {
        this.scanSource = scanSource;
    }

    public Map<String, Device> getDevices() {
        return devices;
    }

    public void setDevices(Map<String, Device> devices) {
        this.devices = devices;
    }

    public List<Vulnerability> getVulnerabilities() {
        return vulnerabilities;
    }

    public void setVulnerabilities(List<Vulnerability> vulnerabilities) {
        this.vulnerabilities = vulnerabilities;
    }

    public List<Alert> getAlerts() {
        return alerts;
    }

    public void setAlerts(List<Alert> alerts) {
        this.alerts = alerts;
    }

    public Map<String, Object> getChanges() {
        return changes;
    }

    public void setChanges(Map<String, Object> changes) {
        this.changes = changes;
    }

    public long getScanDuration() {
        return scanDuration;
    }

    public void setScanDuration(long scanDuration) {
        this.scanDuration = scanDuration;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public int getDeviceCount() {
        return devices.size();
    }

    public int getVulnerabilityCount() {
        return vulnerabilities.size();
    }

    public int getAlertCount() {
        return alerts.size();
    }
}
