//go:build linux

package monitor

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"reti/src/logging"
)

const sampleInterval = time.Second

type cpuSnapshot struct {
	procTicks  uint64
	totalTicks uint64
}

type netSnapshot struct {
	rxBytes uint64
	txBytes uint64
}

func StartResourceLogger() {
	go func() {
		prevCPU, err := readCPUSnapshot()
		if err != nil {
			return
		}
		prevNet, err := readNetSnapshot()
		if err != nil {
			return
		}

		ticker := time.NewTicker(sampleInterval)
		defer ticker.Stop()

		for range ticker.C {
			curCPU, err := readCPUSnapshot()
			if err != nil {
				continue
			}
			curNet, err := readNetSnapshot()
			if err != nil {
				continue
			}

			cpuPercent := calcCPUPercent(prevCPU, curCPU)
			rxMbps, txMbps := calcNetMbps(prevNet, curNet, sampleInterval.Seconds())

			msg := fmt.Sprintf("resource cpu_percent=%.2f rx_mbps=%.2f tx_mbps=%.2f", cpuPercent, rxMbps, txMbps)
			logging.PrintLog(true, logging.InfoLog, msg)

			prevCPU = curCPU
			prevNet = curNet
		}
	}()
}

func calcCPUPercent(prev, cur cpuSnapshot) float64 {
	if cur.totalTicks <= prev.totalTicks || cur.procTicks < prev.procTicks {
		return 0
	}
	deltaProc := float64(cur.procTicks - prev.procTicks)
	deltaTotal := float64(cur.totalTicks - prev.totalTicks)
	return deltaProc / deltaTotal * 100 * float64(runtime.NumCPU())
}

func calcNetMbps(prev, cur netSnapshot, seconds float64) (float64, float64) {
	if seconds <= 0 {
		return 0, 0
	}
	var deltaRx, deltaTx uint64
	if cur.rxBytes >= prev.rxBytes {
		deltaRx = cur.rxBytes - prev.rxBytes
	}
	if cur.txBytes >= prev.txBytes {
		deltaTx = cur.txBytes - prev.txBytes
	}
	return float64(deltaRx) * 8 / seconds / 1_000_000, float64(deltaTx) * 8 / seconds / 1_000_000
}

func readCPUSnapshot() (cpuSnapshot, error) {
	procTicks, err := readProcessTicks()
	if err != nil {
		return cpuSnapshot{}, err
	}
	totalTicks, err := readTotalCPUTicks()
	if err != nil {
		return cpuSnapshot{}, err
	}
	return cpuSnapshot{procTicks: procTicks, totalTicks: totalTicks}, nil
}

func readProcessTicks() (uint64, error) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, err
	}
	line := string(data)
	closing := strings.LastIndex(line, ")")
	if closing < 0 || closing+2 >= len(line) {
		return 0, fmt.Errorf("invalid /proc/self/stat")
	}
	fields := strings.Fields(line[closing+2:])
	if len(fields) < 13 {
		return 0, fmt.Errorf("short /proc/self/stat")
	}
	utime, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return 0, err
	}
	stime, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return 0, err
	}
	return utime + stime, nil
}

func readTotalCPUTicks() (uint64, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0, fmt.Errorf("empty /proc/stat")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 2 || fields[0] != "cpu" {
		return 0, fmt.Errorf("invalid /proc/stat cpu line")
	}

	var total uint64
	for _, field := range fields[1:] {
		v, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return 0, err
		}
		total += v
	}
	return total, nil
}

func readNetSnapshot() (netSnapshot, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return netSnapshot{}, err
	}
	defer f.Close()

	var rxTotal uint64
	var txTotal uint64
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 16 {
			continue
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return netSnapshot{}, err
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return netSnapshot{}, err
		}
		rxTotal += rx
		txTotal += tx
	}
	if err := scanner.Err(); err != nil {
		return netSnapshot{}, err
	}
	return netSnapshot{rxBytes: rxTotal, txBytes: txTotal}, nil
}
