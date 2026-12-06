// ScamShield Offline Machine Learning Inference Engine (Manifest V3 Compatible)
// Zero external network dependencies, pure deterministic JavaScript inference
// Performs character n-gram extraction (char_wb), TF-IDF weighting, L2 normalization,
// Logistic Regression linear algebra dot-product, and Softmax probability calculation.

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.ScamML = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {

  const loadedModels = {
    url: null,
    text_email: null,
    payment: null
  };

  const modelMetadata = {
    url: { loaded: false, lastLoaded: null, error: null, version: null },
    text_email: { loaded: false, lastLoaded: null, error: null, version: null },
    payment: { loaded: false, lastLoaded: null, error: null, version: null }
  };

  /**
   * Validate version format (e.g., '1.0.0', 'v2.0.0', '2.0.0-experimental').
   */
  function isValidModelVersion(ver) {
    if (ver === undefined || ver === null) return true;
    return typeof ver === "string" && /^[vV]?\d+(\.\d+)*(-[a-zA-Z0-9.]+)?$/.test(ver.trim());
  }

  /**
   * Validate model schema to ensure safe loading.
   */
  function validateModelSchema(model) {
    if (!model || typeof model !== "object") return false;
    if (!model.task || !Array.isArray(model.classes) || model.classes.length === 0) return false;
    if (!model.vocabulary || typeof model.vocabulary !== "object") return false;
    if (!Array.isArray(model.idf) || !Array.isArray(model.coefficients) || !Array.isArray(model.intercepts)) return false;
    if (model.coefficients.length !== model.classes.length) return false;
    if (model.model_version && !isValidModelVersion(model.model_version)) return false;
    return true;
  }

  /**
   * Load and register a model artifact.
   */
  function registerModel(task, modelData) {
    if (!validateModelSchema(modelData)) {
      console.warn(`[ScamML] Invalid model schema provided for task [${task}]`);
      if (modelMetadata[task]) {
        modelMetadata[task] = {
          loaded: false,
          lastLoaded: null,
          error: "Invalid model schema or corrupted artifact",
          version: null
        };
      }
      return false;
    }
    loadedModels[task] = modelData;
    if (modelMetadata[task]) {
      modelMetadata[task] = {
        loaded: true,
        lastLoaded: new Date().toISOString(),
        error: null,
        version: modelData.model_version || "2.0.0"
      };
    }
    return true;
  }

  /**
   * Character n-gram extraction matching scikit-learn's 'char_wb' analyzer.
   * Splits text into whitespace-delimited tokens, pads each token with a single space,
   * and extracts n-grams of lengths between minN and maxN.
   */
  function extractCharWbNgrams(text, minN, maxN) {
    if (!text || typeof text !== "string") return {};
    const lower = text.toLowerCase();
    const tokens = lower.split(/\s+/).filter(Boolean);
    const ngrams = {};

    for (let t = 0; t < tokens.length; t++) {
      const padded = " " + tokens[t] + " ";
      const len = padded.length;
      for (let n = minN; n <= maxN; n++) {
        for (let i = 0; i <= len - n; i++) {
          const gram = padded.substring(i, i + n);
          ngrams[gram] = (ngrams[gram] || 0) + 1;
        }
      }
    }
    return ngrams;
  }

  /**
   * Compute TF-IDF sparse vector and L2 norm.
   */
  function featurize(text, model) {
    const minN = model.feature_config?.ngram_range?.[0] || 3;
    const maxN = model.feature_config?.ngram_range?.[1] || 5;
    const rawCounts = extractCharWbNgrams(text, minN, maxN);
    const vocab = model.vocabulary;
    const idf = model.idf;

    const featureVector = []; // Array of { idx, val }
    let sumSquares = 0;

    for (const [gram, count] of Object.entries(rawCounts)) {
      const idx = vocab[gram];
      if (idx !== undefined && idx < idf.length) {
        // TF-IDF: count * idf[idx]
        const tfidfVal = count * idf[idx];
        featureVector.push({ idx, val: tfidfVal, gram });
        sumSquares += tfidfVal * tfidfVal;
      }
    }

    // L2 Normalization
    const norm = Math.sqrt(sumSquares);
    if (norm > 0) {
      for (let i = 0; i < featureVector.length; i++) {
        featureVector[i].val /= norm;
      }
    }

    return featureVector;
  }

  /**
   * Predict class probabilities using Logistic Regression weights.
   */
  function predict(task, text, options = {}) {
    const model = loadedModels[task];
    if (!model) {
      return {
        available: false,
        reason: `Model for task [${task}] is not loaded.`
      };
    }

    const isGateEnforced = options.enforceGate !== false;
    const allowExperimental = options.allowExperimental === true;

    // Production gate enforcement
    if (isGateEnforced && model.activation_status !== "enabled" && !allowExperimental) {
      return {
        available: false,
        model_confidence: null,
        confidence_level: "unavailable",
        activation_status: model.activation_status,
        is_production_ready: model.is_production_ready || false,
        reason: `Model [${task}] is disabled pending production gate verification. Requires minimum 1,000 reviewed samples per class.`
      };
    }

    if (!text || typeof text !== "string" || !text.trim()) {
      return {
        available: true,
        predicted_class: model.classes[0],
        confidence: 0,
        model_confidence: null,
        confidence_level: "unavailable",
        probabilities: {},
        top_features: [],
        note: "Empty input evaluated."
      };
    }

    const cleanText = text.trim();
    const sparseFeats = featurize(cleanText, model);
    const featureCoverage = sparseFeats.length;
    const numClasses = model.classes.length;
    const logits = new Array(numClasses);
    const temperature = Math.max(0.1, Number(model.calibration?.temperature || 1.0));

    // Compute decision values: (dot(coef, x) + intercept) / temperature
    for (let c = 0; c < numClasses; c++) {
      let score = model.intercepts[c] || 0;
      const coefRow = model.coefficients[c];
      for (let f = 0; f < sparseFeats.length; f++) {
        score += sparseFeats[f].val * coefRow[sparseFeats[f].idx];
      }
      logits[c] = score / temperature;
    }

    // Softmax probabilities with numerical stability (subtract max logit)
    const maxLogit = Math.max(...logits);
    let sumExp = 0;
    const expScores = new Array(numClasses);
    for (let c = 0; c < numClasses; c++) {
      expScores[c] = Math.exp(logits[c] - maxLogit);
      sumExp += expScores[c];
    }

    const probabilities = {};
    let bestClassIdx = 0;
    let maxProb = -1;

    for (let c = 0; c < numClasses; c++) {
      const prob = sumExp > 0 ? expScores[c] / sumExp : 1 / numClasses;
      const className = model.classes[c];
      probabilities[className] = Number(prob.toFixed(4));
      if (prob > maxProb) {
        maxProb = prob;
        bestClassIdx = c;
      }
    }

    const predictedClass = model.classes[bestClassIdx];
    const minCoverage = Number(model.calibration?.min_feature_coverage || 2);
    const maxCap = Number(model.calibration?.max_confidence_cap || 0.98);
    let oodDetected = false;
    let modelConfidence = null;
    let confidenceLevel = "unavailable";

    if (featureCoverage === 0) {
      oodDetected = true;
      modelConfidence = null;
      confidenceLevel = "unavailable";
    } else if (featureCoverage < minCoverage) {
      oodDetected = true;
      modelConfidence = Number((Math.min(maxProb, 0.54) * 100).toFixed(1));
      confidenceLevel = "low";
    } else {
      modelConfidence = Number((Math.min(maxProb, maxCap) * 100).toFixed(1));
      confidenceLevel = modelConfidence >= 80 ? "high" : modelConfidence >= 55 ? "medium" : "low";
    }

    // Compute top contributing n-gram features for explainability
    const contributions = [];
    const bestCoefs = model.coefficients[bestClassIdx];
    for (let f = 0; f < sparseFeats.length; f++) {
      const feat = sparseFeats[f];
      const weight = bestCoefs[feat.idx];
      const contrib = feat.val * weight;
      if (contrib > 0.001) {
        contributions.push({
          ngram: feat.gram,
          contribution: Number(contrib.toFixed(4))
        });
      }
    }
    contributions.sort((a, b) => b.contribution - a.contribution);
    const topFeatures = contributions.slice(0, 5);

    return {
      available: true,
      task,
      predicted_class: predictedClass,
      confidence: Number(maxProb.toFixed(4)),
      model_confidence: modelConfidence,
      confidence_level: confidenceLevel,
      calibration_method: model.calibration?.method || "temperature_scaling",
      feature_coverage: featureCoverage,
      ood_detected: oodDetected,
      probabilities,
      top_features: topFeatures,
      activation_status: model.activation_status,
      is_production_ready: model.is_production_ready || false,
      model_version: model.model_version || "2.1.0"
    };
  }

  /**
   * Helper to load JSON model artifact in browser or Node environment.
   */
  async function loadModel(task, modelPathOrObject) {
    if (typeof modelPathOrObject === "object") {
      return registerModel(task, modelPathOrObject);
    }
    if (typeof fetch === "function") {
      try {
        const res = await fetch(modelPathOrObject);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        return registerModel(task, data);
      } catch (err) {
        console.warn(`[ScamML] Could not load model for ${task} from ${modelPathOrObject}:`, err);
        if (modelMetadata[task]) {
          modelMetadata[task] = {
            loaded: false,
            lastLoaded: null,
            error: err.message || "Failed to load model",
            version: null
          };
        }
        return false;
      }
    }
    return false;
  }

  /**
   * Get runtime inspection status for a specific model task.
   */
  function getModelStatus(task) {
    const meta = modelMetadata[task];
    const model = loadedModels[task];
    if (!meta || !meta.loaded || !model) {
      return {
        task,
        loaded: false,
        active: false,
        status: "unavailable",
        activation_status: "unavailable",
        is_production_ready: false,
        model_version: null,
        offline_available: true,
        last_loaded: null,
        error: meta?.error || "Model not loaded"
      };
    }

    const isProd = Boolean(model.is_production_ready && model.activation_status === "enabled");
    return {
      task,
      loaded: true,
      active: isProd,
      status: isProd ? "production" : (model.activation_status || "shadow"),
      activation_status: model.activation_status || "disabled_insufficient_sample_size",
      is_production_ready: Boolean(model.is_production_ready),
      model_version: model.model_version || meta.version || "2.0.0",
      offline_available: true,
      last_loaded: meta.lastLoaded,
      classes: model.classes || [],
      error: null
    };
  }

  /**
   * Get runtime status for all supported models.
   */
  function getAllModelStatuses() {
    return {
      url: getModelStatus("url"),
      text_email: getModelStatus("text_email"),
      payment: getModelStatus("payment"),
      timestamp: new Date().toISOString()
    };
  }

  return {
    validateModelSchema,
    registerModel,
    loadModel,
    extractCharWbNgrams,
    featurize,
    predict,
    getModelStatus,
    getAllModelStatuses,
    getLoadedModel: (task) => loadedModels[task],
    isModelLoaded: (task) => Boolean(loadedModels[task])
  };
});
