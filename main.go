package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Constants for AMR-WB storage format
var amrWbHeader = []byte("#!AMR-WB\n")

// StreamDirection identifies if it's the caller or callee
type StreamDirection int

const (
	DirUnknown StreamDirection = iota
	DirForward                 // Person 1 (e.g., Caller -> Callee)
	DirReverse                 // Person 2 (e.g., Callee -> Caller)
)

// CallInfo tracks SIP call details
type CallInfo struct {
	CallID    string
	SrcIP     string
	DstIP     string
	AudioPort int
	Protocol  string // "UDP" usually
	StartTime time.Time
	// RTP Streams associated with this call
	Streams map[string]*RTPStream // Key: "IP:Port"
}

// RTPStream collects packets for a specific flow
type RTPStream struct {
	SSRC      uint32
	Packets   []RTPPacket
	IP        string
	Port      int
	Direction StreamDirection
}

// RTPPacket holds the payload and sequencing info
type RTPPacket struct {
	Seq       uint16
	Timestamp uint32
	Payload   []byte // Extracted AMR payload
}

func main() {
	// 1. Configuration
	// pcapDir := "/Users/hema/Desktop/Experiments/AI-test-projects/data/pcaps/rtp_scscf-pcscf (1)"
	pcapDir := "/Users/hema/Desktop/Experiments/AI-test-projects/data/pcaps/torawezh"
	outputBaseDir := "extracted_calls"

	// 2. Discover Files
	files, err := filepath.Glob(filepath.Join(pcapDir, "*.pcap"))
	if err != nil {
		log.Fatalf("Failed to glob files: %v", err)
	}
	if len(files) == 0 {
		log.Fatalf("No PCAP files found in %s", pcapDir)
	}
	fmt.Printf("Found %d PCAP files\n", len(files))

	// 3. Data Structures
	calls := make(map[string]*CallInfo) // Call-ID -> CallInfo
	rtpMap := make(map[string]string)   // "IP:Port" -> Call-ID

	// Pre-pass: We need to parse SIP to establish calls and RTP ports.
	packetCount := 0

	for _, file := range files {
		fmt.Printf("Processing %s...\n", filepath.Base(file))
		handle, err := pcap.OpenOffline(file)
		if err != nil {
			log.Printf("Error opening %s: %v", file, err)
			continue
		}
		defer handle.Close()

		packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

		for packet := range packetSource.Packets() {
			packetCount++

			// 1. Check for SIP
			ipLayer := packet.Layer(layers.LayerTypeIPv4)
			if ipLayer == nil {
				continue
			}
			ip, _ := ipLayer.(*layers.IPv4)
			srcIP := ip.SrcIP.String()
			dstIP := ip.DstIP.String()

			// Check UDP
			udpLayer := packet.Layer(layers.LayerTypeUDP)
			tcpLayer := packet.Layer(layers.LayerTypeTCP)

			var payload []byte
			var dstPort int

			if udpLayer != nil {
				udp, _ := udpLayer.(*layers.UDP)
				payload = udp.Payload
				dstPort = int(udp.DstPort)
			} else if tcpLayer != nil {
				tcp, _ := tcpLayer.(*layers.TCP)
				payload = tcp.Payload
				dstPort = int(tcp.DstPort)
			} else {
				continue
			}

			// Heuristic SIP Detection
			sPayload := string(payload)
			if strings.Contains(sPayload, "SIP/2.0") || strings.Contains(sPayload, "INVITE sip:") {
				parseSIP(sPayload, srcIP, dstIP, calls, rtpMap)
			}

			// RTP Detection
			key := fmt.Sprintf("%s:%d", dstIP, dstPort)
			if callID, ok := rtpMap[key]; ok {
				handleRTP(packet, callID, calls, srcIP, dstPort)
			}
		}
	}

	fmt.Printf("Processed %d packets. Found %d calls.\n", packetCount, len(calls))

	// 4. Post-Process and Save
	err = os.MkdirAll(outputBaseDir, 0755)
	if err != nil {
		log.Fatal(err)
	}

	for id, call := range calls {
		if len(call.Streams) == 0 {
			continue
		}
		fmt.Printf("Saving Call %s...\n", id)
		saveCall(call, outputBaseDir)
	}
}

func parseSIP(payload, srcIP, dstIP string, calls map[string]*CallInfo, rtpMap map[string]string) {
	lines := strings.Split(payload, "\r\n")
	var callID string

	for _, line := range lines {
		if strings.HasPrefix(line, "Call-ID:") {
			callID = strings.TrimSpace(strings.TrimPrefix(line, "Call-ID:"))
		} else if strings.HasPrefix(line, "i:") { // Compact header
			callID = strings.TrimSpace(strings.TrimPrefix(line, "i:"))
		}
	}

	if callID == "" {
		return
	}

	// Init call if new
	if _, exists := calls[callID]; !exists {
		calls[callID] = &CallInfo{
			CallID:    callID,
			StartTime: time.Now(), // approximate
			Streams:   make(map[string]*RTPStream),
		}
	}

	// Parse SDP for audio port
	var audioPort int
	var mediaIP string

	inSDP := false
	for _, line := range lines {
		if line == "" {
			inSDP = true // Body starts after empty line
			continue
		}
		if !inSDP {
			continue
		}

		// Debug: Print relevant SDP lines
		if strings.HasPrefix(line, "m=audio") || strings.HasPrefix(line, "a=rtpmap") || strings.HasPrefix(line, "a=fmtp") {
			fmt.Println("SDP Line:", line)
		}

		if strings.HasPrefix(line, "c=IN IP4 ") {
			mediaIP = strings.TrimSpace(strings.TrimPrefix(line, "c=IN IP4 "))
		}

		if strings.HasPrefix(line, "m=audio ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				fmt.Sscanf(parts[1], "%d", &audioPort)
			}
		}
	}

	if audioPort != 0 && mediaIP != "" {
		key := fmt.Sprintf("%s:%d", mediaIP, audioPort)
		rtpMap[key] = callID
	}
}

func handleRTP(packet gopacket.Packet, callID string, calls map[string]*CallInfo, ip string, port int) {
	call := calls[callID]

	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return
	}
	udp, _ := udpLayer.(*layers.UDP)

	if len(udp.Payload) < 12 {
		return
	}

	payload := udp.Payload
	firstByte := payload[0]
	version := (firstByte >> 6) & 0x03
	if version != 2 {
		return // Not RTP v2
	}

	seq := binary.BigEndian.Uint16(payload[2:4])
	ts := binary.BigEndian.Uint32(payload[4:8])
	ssrc := binary.BigEndian.Uint32(payload[8:12])

	headerLen := 12
	cc := firstByte & 0x0F
	headerLen += int(cc) * 4

	if len(payload) <= headerLen {
		return
	}

	rtpPayload := payload[headerLen:]

	streamKey := fmt.Sprintf("%s:%d", ip, port)

	stream, exists := call.Streams[streamKey]
	if !exists {
		dir := DirForward
		if len(call.Streams) > 0 {
			dir = DirReverse
		}

		stream = &RTPStream{
			SSRC:      ssrc,
			IP:        ip,
			Port:      port,
			Direction: dir,
		}
		call.Streams[streamKey] = stream
	}

	stream.Packets = append(stream.Packets, RTPPacket{
		Seq:       seq,
		Timestamp: ts,
		Payload:   rtpPayload,
	})
}

func saveCall(call *CallInfo, baseDir string) {
	safeID := strings.ReplaceAll(call.CallID, "/", "_")
	safeID = strings.ReplaceAll(safeID, ":", "_")
	dir := filepath.Join(baseDir, safeID)
	os.MkdirAll(dir, 0755)

	var leftStream, rightStream *RTPStream
	var streams []*RTPStream
	for _, s := range call.Streams {
		streams = append(streams, s)
	}

	if len(streams) == 0 {
		return
	}

	sort.Slice(streams, func(i, j int) bool {
		return len(streams[i].Packets) > len(streams[j].Packets)
	})

	leftStream = streams[0]
	if len(streams) > 1 {
		rightStream = streams[1]
	}

	if leftStream != nil {
		processStream(leftStream, filepath.Join(dir, "left"))
	}
	if rightStream != nil {
		processStream(rightStream, filepath.Join(dir, "right"))
	}

	if leftStream != nil && rightStream != nil {
		mixAudio(filepath.Join(dir, "left.wav"), filepath.Join(dir, "right.wav"), filepath.Join(dir, "lr.wav"))
	}
}

var amrWbFrameSizes = []int{
	17, 23, 32, 36, 40, 46, 50, 58, 60, 5, 0, 0, 0, 0, 0, 0, // Frame types 0-8, 9(SID), others 0
}

func processStream(stream *RTPStream, basePath string) {
	sort.Slice(stream.Packets, func(i, j int) bool {
		return stream.Packets[i].Seq < stream.Packets[j].Seq
	})

	amrPath := basePath + ".amr"
	wavPath := basePath + ".wav"

	f, err := os.Create(amrPath)
	if err != nil {
		log.Println(err)
		return
	}
	defer f.Close()

	// Write AMR-WB Header
	f.Write(amrWbHeader)

	for _, p := range stream.Packets {
		if len(p.Payload) < 2 {
			continue
		}

		payload := p.Payload

		// Heuristic to detect Bandwidth-Efficient vs Octet-Aligned
		// Octet-Aligned: CMR (4) + R (4, must be 0)
		isOA := (payload[0] & 0x0F) == 0

		if isOA {
			// Octet-Aligned
			if len(payload) > 1 {
				f.Write(payload[1:])
			}
		} else {
			// Bandwidth-Efficient
			// Header is 10 bits: CMR(4) F(1) FT(4) Q(1)
			if len(payload) < 2 {
				continue
			}

			// Byte 0: C C C C F H H H
			// Byte 1: L Q D D D D D D

			// Extract fields
			ft := ((payload[0] & 0x07) << 1) | ((payload[1] >> 7) & 0x01)
			q := (payload[1] >> 6) & 0x01

			// ToC byte for storage: 0 | FT (4) | Q (1) | 0 0
			toc := (ft << 3) | (q << 2)
			f.Write([]byte{byte(toc)})

			if int(ft) >= len(amrWbFrameSizes) {
				continue
			}
			dataBytesNeeded := 0
			switch ft {
			case 0:
				dataBytesNeeded = 17
			case 1:
				dataBytesNeeded = 23
			case 2:
				dataBytesNeeded = 32
			case 3:
				dataBytesNeeded = 36
			case 4:
				dataBytesNeeded = 40
			case 5:
				dataBytesNeeded = 46
			case 6:
				dataBytesNeeded = 51
			case 7:
				dataBytesNeeded = 58
			case 8:
				dataBytesNeeded = 60
			case 9:
				dataBytesNeeded = 5
			default:
				dataBytesNeeded = 0
			}

			limit := len(payload)
			outBuf := make([]byte, limit-1)

			for i := 1; i < limit; i++ {
				var bCurrent = payload[i]
				var bNext byte = 0
				if i+1 < limit {
					bNext = payload[i+1]
				}

				val := ((bCurrent & 0x3F) << 2) | ((bNext & 0xC0) >> 6)
				outBuf[i-1] = val
			}

			// Truncate to expected size
			if dataBytesNeeded > 0 && dataBytesNeeded <= len(outBuf) {
				f.Write(outBuf[:dataBytesNeeded])
			} else {
				// Write all available if unknown/short
				f.Write(outBuf)
			}
		}
	}

	cmd := exec.Command("ffmpeg", "-y", "-i", amrPath, wavPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("FFmpeg error for %s: %v\nOutput: %s", wavPath, err, string(output))
	} else {
		// New: Segment the single channel WAV into 7s chunks
		ext := filepath.Ext(wavPath)
		baseName := strings.TrimSuffix(wavPath, ext)
		segmentPattern := baseName + "_%03d" + ext

		cmdSeg := exec.Command("ffmpeg", "-y", "-i", wavPath,
			"-f", "segment",
			"-segment_time", "7",
			"-c:a", "pcm_s16le",
			segmentPattern)

		outputSeg, errSeg := cmdSeg.CombinedOutput()
		if errSeg != nil {
			log.Printf("Segmentation error for %s: %v\nOutput: %s", wavPath, errSeg, string(outputSeg))
		} else {
			fmt.Printf("Created segmented files: %s\n", segmentPattern)
		}
	}
}

func mixAudio(left, right, baseOut string) {
	// Use pan and amix to merge into stereo, then segment into 7s chunks.
	// Output pattern: baseOut (e.g. lr.wav) -> lr_%03d.wav

	ext := filepath.Ext(baseOut)
	baseName := strings.TrimSuffix(baseOut, ext)
	segmentPattern := baseName + "_%03d" + ext

	cmd := exec.Command("ffmpeg", "-y", "-i", left, "-i", right,
		"-filter_complex", "[0:a]pan=stereo|c0=c0[l];[1:a]pan=stereo|c1=c0[r];[l][r]amix=inputs=2:duration=longest[a]",
		"-map", "[a]",
		"-f", "segment",
		"-segment_time", "7", // remove this for full audio file

		"-c:a", "pcm_s16le",
		segmentPattern)

	output, err := cmd.CombinedOutput()
	if err != nil {
		log.Printf("Mixing/Segmenting error: %v\nOutput: %s", err, string(output))
	} else {
		fmt.Printf("Created segmented stereo files: %s\n", segmentPattern)
	}
}
