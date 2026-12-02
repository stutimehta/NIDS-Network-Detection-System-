
package com.nids.model;

import java.util.ArrayList;
import java.util.List;

public class Device {

    private String ip;
    private String hostname;
    private String os;
    private String macAddress;
    private String state;
    private List<PortInfo> ports;
    private String scanTime;
    private String scanType;
    private String riskLevel;

    public Device() {
        this.ports = new ArrayList<>();
    }

    public Device(String ip, String hostname, String os) {
        this.ip = ip;
        this.hostname = hostname;
        this.os = os;
        this.ports = new ArrayList<>();
    }

    public String getIp() {
        return ip;
    }

    public void setIp(String ip) {
        this.ip = ip;
    }

    public String getHostname() {
        return hostname;
    }

    public void setHostname(String hostname) {
        this.hostname = hostname;
    }

    public String getOs() {
        return os;
    }

    public void setOs(String os) {
        this.os = os;
    }

    public String getMacAddress() {
        return macAddress;
    }

    public void setMacAddress(String macAddress) {
        this.macAddress = macAddress;
    }

    public String getState() {
        return state;
    }

    public void setState(String state) {
        this.state = state;
    }

    public List<PortInfo> getPorts() {
        return ports;
    }

    public void setPorts(List<PortInfo> ports) {
        this.ports = ports;
    }

    public String getScanTime() {
        return scanTime;
    }

    public void setScanTime(String scanTime) {
        this.scanTime = scanTime;
    }

    public String getScanType() {
        return scanType;
    }

    public void setScanType(String scanType) {
        this.scanType = scanType;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }
}
