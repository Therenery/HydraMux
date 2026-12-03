package privilege

// PipeName is the local Windows Named Pipe shared between the unprivileged UI and elevated helper.
const PipeName = `\\.\pipe\hydramux-helper`

// RPCRequest is a single line-delimited JSON-RPC request sent over the Named Pipe.
type RPCRequest struct {
	Method      string `json:"method"`
	AdapterName string `json:"adapterName,omitempty"`
	SwitchName  string `json:"switchName,omitempty"`
	VNICName    string `json:"vnicName,omitempty"`
	MACAddress  string `json:"macAddress,omitempty"`
	Metric      uint32 `json:"metric,omitempty"`
	Snapshot    string `json:"snapshot,omitempty"`
	ProxyAddr   string `json:"proxyAddr,omitempty"`
	ProxyBypass string `json:"proxyBypass,omitempty"`
}

// RPCResponse is the corresponding JSON-RPC response.
type RPCResponse struct {
	OK        bool   `json:"ok"`
	Supported bool   `json:"supported,omitempty"`
	Message   string `json:"message,omitempty"`
	Error     string `json:"error,omitempty"`
}
