
package com.nids.model;

import java.util.UUID;

public class Alert {

    private String id;
    private String alertType;
    private String severity;
    private String message;
    private String deviceIp;
    private String timestamp;
    private boolean acknowledged;
    private boolean resolved;

    public Alert() {
        this.id = UUID.randomUUID().toString();
        this.acknowledged = false;
        this.resolved = false;
    }

    public Alert(String alertType, String severity,
                 String message, String deviceIp,
                 String timestamp) {

        this();

        this.alertType = alertType;
        this.severity = severity;
        this.message = message;
        this.deviceIp = deviceIp;
        this.timestamp = timestamp;
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public String getAlertType() {
        return alertType;
    }

    public void setAlertType(String alertType) {
        this.alertType = alertType;
    }

    public String getSeverity() {
        return severity;
    }

    public void setSeverity(String severity) {
        this.severity = severity;
    }

    public String getMessage() {
        return message;
    }

    public void setMessage(String message) {
        this.message = message;
    }

    public String getDeviceIp() {
        return deviceIp;
    }

    public void setDeviceIp(String deviceIp) {
        this.deviceIp = deviceIp;
    }

    public String getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(String timestamp) {
        this.timestamp = timestamp;
    }

    public boolean isAcknowledged() {
        return acknowledged;
    }

    public void setAcknowledged(boolean acknowledged) {
        this.acknowledged = acknowledged;
    }

    public boolean isResolved() {
        return resolved;
    }

    public void setResolved(boolean resolved) {
        this.resolved = resolved;
    }
}
