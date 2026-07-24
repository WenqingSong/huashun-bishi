package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"banner-fingerprint/internal/fingerprint"
)

// JSON-RPC 2.0 message structures
type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpInitializeResult struct {
	ProtocolVersion string                 `json:"protocolVersion"`
	ServerInfo      mcpServerInfo          `json:"serverInfo"`
	Capabilities    map[string]interface{} `json:"capabilities"`
}

type mcpTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

var tools = []mcpTool{
	{
		Name:        "fingerprint_batch",
		Description: "Identify services from banner strings. Accepts a list of items with ip, port, and banner fields. Returns identification results including protocol, product, version, os_hint, and confidence.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"items": map[string]interface{}{
					"type": "array",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"ip":     map[string]interface{}{"type": "string"},
							"port":   map[string]interface{}{"type": "integer"},
							"banner": map[string]interface{}{"type": "string"},
						},
						"required": []string{"ip", "port", "banner"},
					},
				},
			},
			"required": []string{"items"},
		},
	},
}

func main() {
	rulesPath := os.Getenv("RULES_PATH")
	if rulesPath == "" {
		rulesPath = "configs/rules.json"
	}

	engine, err := fingerprint.LoadRules(rulesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	scanner := bufio.NewScanner(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req jsonRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			writeErrorResponse(writer, nil, -32700, "Parse error")
			continue
		}

		if req.JSONRPC != "2.0" {
			writeErrorResponse(writer, req.ID, -32600, "Invalid Request")
			continue
		}

		// Notification: no id
		if req.ID == nil {
			continue
		}

		handleMethod(writer, &req, engine)
	}

	writer.Flush()
}

func handleMethod(w *bufio.Writer, req *jsonRPCRequest, engine *fingerprint.Engine) {
	switch req.Method {
	case "initialize":
		handleInitialize(w, req)
	case "tools/list":
		handleToolsList(w, req)
	case "tools/call":
		handleToolsCall(w, req, engine)
	default:
		writeErrorResponse(w, req.ID, -32601, fmt.Sprintf("Method not found: %s", req.Method))
	}
}

func handleInitialize(w *bufio.Writer, req *jsonRPCRequest) {
	result, _ := json.Marshal(mcpInitializeResult{
		ProtocolVersion: "2024-11-05",
		ServerInfo: mcpServerInfo{
			Name:    "banner-fingerprint-mcp",
			Version: "1.0.0",
		},
		Capabilities: map[string]interface{}{
			"tools": map[string]interface{}{},
		},
	})
	writeResponse(w, req.ID, result)
}

func handleToolsList(w *bufio.Writer, req *jsonRPCRequest) {
	result, _ := json.Marshal(map[string]interface{}{
		"tools": tools,
	})
	writeResponse(w, req.ID, result)
}

func handleToolsCall(w *bufio.Writer, req *jsonRPCRequest, engine *fingerprint.Engine) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeErrorResponse(w, req.ID, -32602, "Invalid params")
		return
	}

	if params.Name != "fingerprint_batch" {
		writeErrorResponse(w, req.ID, -32602, fmt.Sprintf("Unknown tool: %s", params.Name))
		return
	}

	var args struct {
		Items []fingerprint.BannerInput `json:"items"`
	}
	if err := json.Unmarshal(params.Arguments, &args); err != nil {
		writeErrorResponse(w, req.ID, -32602, "Invalid arguments: expected {items: [...]}")
		return
	}

	results := engine.Identify(args.Items)
	resultsJSON, err := json.Marshal(results)
	if err != nil {
		writeErrorResponse(w, req.ID, -32603, "Internal error: failed to serialize results")
		return
	}

	content := []map[string]interface{}{
		{
			"type": "text",
			"text": string(resultsJSON),
		},
	}
	result, _ := json.Marshal(map[string]interface{}{
		"content": content,
	})
	writeResponse(w, req.ID, result)
}

func writeResponse(w *bufio.Writer, id *int, result json.RawMessage) {
	resp := jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	data, _ := json.Marshal(resp)
	w.Write(data)
	w.WriteByte('\n')
	w.Flush()
}

func writeErrorResponse(w *bufio.Writer, id *int, code int, message string) {
	resp := jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{
			Code:    code,
			Message: message,
		},
	}
	data, _ := json.Marshal(resp)
	w.Write(data)
	w.WriteByte('\n')
	w.Flush()
}
