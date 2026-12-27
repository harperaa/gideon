package webapps

import (
	"slices"
	"strings"
)

// ModelAPI tells how sure it is that a path belongs to the API of the gateway.
// Requests to such a path are refused, and nothing that was sent is kept.
type ModelAPI int

const (
	// NotModelAPI is for every other path.
	NotModelAPI ModelAPI = iota
	// GatewayAPI is for paths that the gateway owns. A rule of the decoy that
	// names such a path goes first, because it was there before.
	GatewayAPI
	// Inference is for paths that take a prompt or other content for a model.
	// They are always refused, also when the decoy has a rule for them.
	Inference
)

// inferenceWords are the last segments of paths that take content for a model.
// They count below every prefix, because clients put the path behind any base
// URL that they are given.
var inferenceWords = wordSet(
	"chat", "completion", "completions", "message", "messages", "count_tokens", "response", "responses",
	"embed", "embeddings", "embedding", "generate", "generate_stream", "rerank", "reranking", "moderations",
	"converse", "converse-stream", "invoke", "invocations", "invoke-with-response-stream",
	"infer", "infill", "predict", "tokenize", "detokenize", "classify", "pooling", "score",
	"transcriptions", "translations", "speech", "generations", "txt2img", "img2img", "prompt", "realtime",
)

// gatewayRoots are first segments that belong to the gateway, or to the API of a
// provider that such a gateway passes on.
var gatewayRoots = wordSet(
	"ui", "sso", "v1", "v2", "v1beta", "v1alpha", "openai", "anthropic", "azure_ai", "bedrock",
	"vertex_ai", "vertex-ai", "gemini", "cohere", "mistral", "engines", "deployments", "assistants", "threads",
	"batches", "files", "fine_tuning", "vector_stores", "model", "models", "key", "spend", "guardrails", "health",
)

// gatewayPaths are longer paths of the gateway whose first segment is a common
// word, so that it can belong to the decoy.
var gatewayPaths = []string{
	"/user/new", "/user/info", "/user/list", "/user/update", "/team/new", "/team/info", "/team/list",
	"/global/spend", "/audio/speech", "/images/edits", "/images/variations", "/search/tools",
	"/config/update", "/config/yaml", "/get/config/callbacks",
	// The API of a local model server.
	"/api/tags", "/api/show", "/api/ps", "/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete",
	"/api/version", "/api/blobs", "/api/v0", "/api/v1/models",
}

func wordSet(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, word := range words {
		set[word] = true
	}
	return set
}

// ModelAPIOf classifies a path that Clean returned.
func ModelAPIOf(clean string) ModelAPI {
	lower := strings.ToLower(clean)
	segments := strings.Split(strings.TrimPrefix(lower, "/"), "/")
	if isInference(segments[len(segments)-1]) {
		return Inference
	}
	if gatewayRoots[segments[0]] || slices.ContainsFunc(segments, isInference) ||
		slices.ContainsFunc(gatewayPaths, func(target string) bool {
			return lower == target || strings.HasPrefix(lower, target+"/")
		}) {
		return GatewayAPI
	}
	return NotModelAPI
}

func isInference(segment string) bool {
	// Some APIs put the verb behind a colon, as in models/name:generateContent.
	name, verb, hasVerb := strings.Cut(segment, ":")
	return inferenceWords[segment] || hasVerb && (inferenceWords[name] || slices.ContainsFunc(
		[]string{"generate", "embed", "predict", "tokens"}, func(word string) bool { return strings.Contains(verb, word) }))
}

// InferencePaths are the usual paths of Inference. They are for the tests and
// for the check of a configuration; ModelAPIOf also knows many others.
func InferencePaths() []string {
	return []string{
		"/v1/chat/completions", "/chat/completions", "/v1/completions", "/completions", "/v1/messages",
		"/v1/messages/count_tokens", "/v1/responses", "/responses", "/v1/embeddings", "/embeddings",
		"/v1/moderations", "/v1/rerank", "/rerank", "/v1/audio/transcriptions", "/v1/audio/translations",
		"/v1/audio/speech", "/v1/images/generations", "/v1/realtime", "/api/chat", "/api/generate", "/api/embed",
		"/api/embeddings", "/generate", "/invocations", "/openai/deployments/any/chat/completions",
		"/engines/any/completions", "/v1beta/models/any:generateContent", "/v1beta/models/any:streamGenerateContent",
		"/model/any/converse", "/model/any/invoke",
	}
}

// ListingPaths are the usual paths of the gateway that list or manage something.
func ListingPaths() []string {
	return []string{
		"/v1/models", "/models", "/v1/models/any", "/v1/model/info", "/model/info", "/api/tags", "/api/show", "/api/version",
		"/key/info", "/key/list", "/user/info", "/team/list", "/spend/logs", "/global/spend",
		"/v1/files", "/files", "/v1/batches", "/v1/responses/any", "/health", "/health/readiness",
	}
}
