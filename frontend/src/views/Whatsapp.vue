
<script setup lang="ts">
import { ref, computed, onBeforeUnmount } from 'vue'

type InputMode = 'text' | 'screenshot'

const mode = ref<InputMode>('text')
const message = ref('')
const selectedFile = ref<File | null>(null)
  // WhatsApp input details
const mobile_number = ref('')
const country_code = ref('+91')
const previewUrl = ref('')
const extractedText = ref('')
const isExtracting = ref(false)
const isAnalyzing = ref(false)
const error = ref('')
const result = ref<any>(null)

const fileInput = ref<HTMLInputElement | null>(null)

const canAnalyze = computed(() => {
  return message.value.trim().length > 0 && !isAnalyzing.value
})

function changeMode(newMode: InputMode) {
  mode.value = newMode
  error.value = ''
  result.value = null
}

async function analyzeMessage() {
  if (!message.value.trim()) {
    error.value = 'Please enter or extract a WhatsApp message.'
    return
  }

  isAnalyzing.value = true
  error.value = ''
  result.value = null

  try {
    const response = await fetch(
      'http://localhost:8000/api/whatsapp/analyze',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          message: message.value.trim(),
          mobile_number: mobile_number.value.trim(),
          country_code: country_code.value,
          source: mode.value,
        }),
      }
    )

    const data = await response.json()

    if (!response.ok || !data.success) {
      throw new Error(data.error || 'Message analysis failed.')
    }

    result.value = data

  } catch (err) {
    error.value =
      err instanceof Error
        ? err.message
        : 'Unable to connect to the Python backend.'
  } finally {
    isAnalyzing.value = false
  }
}
onBeforeUnmount(() => {
  if (previewUrl.value) {
    URL.revokeObjectURL(previewUrl.value)
  }
})
</script>

<template>
  <div class="min-h-screen bg-[#08111f] px-6 py-8 text-slate-200">

    <!-- Page Header -->
    <div class="mx-auto max-w-6xl">

      <div class="mb-8 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div class="mb-2 flex items-center gap-2 text-sm text-cyan-400">
            <span class="h-2 w-2 rounded-full bg-cyan-400"></span>
            CHANNEL ANALYSIS / WHATSAPP
          </div>

          <h1 class="text-3xl font-bold tracking-tight text-white">
            WhatsApp Intelligence
          </h1>

          <p class="mt-2 text-sm text-slate-400">
            Analyze suspicious messages using AI-powered threat detection.
          </p>
        </div>

        <div class="flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-400">
          <span class="h-2 w-2 rounded-full bg-emerald-400"></span>
          ANALYSIS MODULE
        </div>
      </div>

      <div class="grid grid-cols-1 gap-6 lg:grid-cols-3">

        <!-- Main Input Section -->
        <div class="space-y-6 lg:col-span-2">

          <div class="rounded-2xl border border-slate-800 bg-[#101d2d] p-6">

            <div class="mb-6">
              <h2 class="text-lg font-semibold text-white">
                Message Investigation
              </h2>
              <p class="mt-1 text-xs text-slate-400">
                Choose how you want to provide the WhatsApp message.
              </p>
            </div>
            <!-- WhatsApp Sender Details -->
<div class="mb-6 grid grid-cols-1 gap-5 md:grid-cols-2">

  <!-- Country Code -->
  <div>
    <label class="mb-2 block text-sm font-medium text-slate-300">
      Country Code
    </label>

    <select
      v-model="country_code"
      class="w-full rounded-xl border border-slate-700 bg-[#091422] p-3 text-sm text-white outline-none focus:border-cyan-400"
    >
      <option value="+91">India (+91)</option>
      <option value="+1">USA (+1)</option>
      <option value="+44">UK (+44)</option>
      <option value="+971">UAE (+971)</option>
      <option value="+61">Australia (+61)</option>
    </select>
  </div>

  <!-- Mobile Number -->
  <div>
    <label class="mb-2 block text-sm font-medium text-slate-300">
      Mobile Number
    </label>

    <input
      v-model="mobile_number"
      type="tel"
      placeholder="Enter mobile number"
      class="w-full rounded-xl border border-slate-700 bg-[#091422] p-3 text-sm text-white outline-none focus:border-cyan-400"
    />
  </div>

  <!-- Language -->
  

</div>
          

            <!-- Text Input -->
            <div v-if="mode === 'text'" class="space-y-3">

              <label class="text-sm font-medium text-slate-300">
                WhatsApp Message Content
              </label>

              <textarea
                v-model="message"
                rows="9"
                maxlength="10000"
                placeholder="Paste the WhatsApp message you want to investigate..."
                class="w-full resize-y rounded-xl border border-slate-700 bg-[#091422] p-4 text-sm leading-6 text-slate-200 outline-none transition placeholder:text-slate-600 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-400/10"
              ></textarea>

              <div class="flex justify-between text-xs text-slate-500">
                <span>Enter the complete message for better analysis.</span>
                <span>{{ message.length }}/10000</span>
              </div>
            </div>


            <!-- Error -->
            <div
              v-if="error"
              class="mt-5 rounded-xl border border-rose-500/20 bg-rose-500/10 p-3 text-sm text-rose-400"
            >
              {{ error }}
            </div>

            <!-- Analyze Button -->
            <button
              @click="analyzeMessage"
              :disabled="!canAnalyze"
              class="mt-6 flex w-full items-center justify-center gap-3 rounded-xl bg-cyan-400 py-4 text-sm font-bold text-[#08111f] shadow-lg shadow-cyan-400/10 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <svg v-if="isAnalyzing" class="h-5 w-5 animate-spin"
                fill="none" viewBox="0 0 24 24">
                <circle class="opacity-25" cx="12" cy="12" r="10"
                  stroke="currentColor" stroke-width="4"/>
                <path class="opacity-75" fill="currentColor"
                  d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z"/>
              </svg>

              {{ isAnalyzing ? 'Analyzing Message...' : 'Analyze WhatsApp Message' }}
            </button>

          </div>
        </div>

        <!-- Right Side Information -->
        <div class="space-y-6">

          <div class="rounded-2xl border border-slate-800 bg-[#101d2d] p-5">
            <h3 class="font-semibold text-white">
              Analysis Overview
            </h3>

            <p class="mt-2 text-xs leading-5 text-slate-400">
              Your message will be examined by the AI detection engine
              and available cybersecurity intelligence sources.
            </p>

            <div class="mt-5 space-y-4">

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">01</span>
                </div>
                <div>
                  <p class="text-sm font-medium text-white">Text Analysis</p>
                  <p class="text-xs text-slate-500">Message classification</p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">02</span>
                </div>
                <div>
                  <p class="text-sm font-medium text-white">Threat Intelligence</p>
                  <p class="text-xs text-slate-500">Available indicators lookup</p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">03</span>
                </div>
                <div>
                  <p class="text-sm font-medium text-white">Risk Assessment</p>
                  <p class="text-xs text-slate-500">Explainable risk score</p>
                </div>
              </div>

            </div>
          </div>

          
<div class="rounded-2xl border border-cyan-400/20 bg-cyan-400/5 p-5">
  <div class="mb-3 flex items-center gap-2 text-cyan-400">
    <span>ⓘ</span>
    <h3 class="text-sm font-semibold">Privacy Notice</h3>
  </div>

  <div class="space-y-3 text-xs leading-5 text-slate-400">
    <p>
      <span class="font-semibold text-slate-200">Message Processing:</span>
      Messages submitted for analysis are processed by the SENTINEL AI
      backend to identify potential phishing, fraud and social-engineering threats.
    </p>

    <p>
      <span class="font-semibold text-slate-200">Screenshot Processing:</span>
      Uploaded screenshots may be processed using OCR (Optical Character
      Recognition) to extract conversation text before threat analysis.
    </p>

    <p>
      <span class="font-semibold text-slate-200">Personal Information:</span>
      Avoid uploading screenshots containing passwords, OTPs, bank details,
      private conversations or other sensitive personal information.
    </p>

    <p>
      <span class="font-semibold text-slate-200">Data Usage:</span>
      The extracted text and submitted message are sent to the backend
      for analysis. Do not assume that uploaded data is automatically
      deleted or stored securely unless your backend implements those controls.
    </p>

    <p>
      <span class="font-semibold text-slate-200">Analysis Limitations:</span>
      Automated results may contain errors. Always verify suspicious
      messages independently before taking action.
    </p>
  </div>

  <div class="mt-4 border-t border-cyan-400/10 pt-3">
    <p class="text-[10px] font-semibold tracking-wider text-cyan-400">
      SENTINEL AI · PRIVACY & SECURITY
    </p>
  </div>
</div>


        </div>
      </div>

      <!-- Analysis Result -->
      <!-- THREAT ANALYSIS REPORT -->
<div
  v-if="result"
  class="mt-6 space-y-6 rounded-2xl border border-slate-800 bg-[#101d2d] p-6"
>
  <!-- Report Header -->
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 class="text-xl font-bold text-white">
        Threat Analysis Report
      </h2>
      <p class="mt-1 text-xs text-slate-400">
        AI/ML and Cybersecurity Engine Assessment
      </p>
    </div>

    <span
      class="rounded-full px-4 py-2 text-xs font-bold"
      :class="result.verdict === 'High Risk'
        ? 'bg-rose-500/10 text-rose-400'
        : result.verdict === 'Medium Risk'
          ? 'bg-amber-500/10 text-amber-400'
          : 'bg-emerald-500/10 text-emerald-400'"
    >
      {{ result.verdict }}
    </span>
  </div>

  <!-- Final Threat Score -->
  <div class="rounded-2xl border border-cyan-400/20 bg-cyan-400/5 p-6">
    <p class="text-sm text-slate-400">
      Overall Threat Percentage
    </p>

    <div class="mt-2 flex items-end gap-2">
      <span class="text-5xl font-bold text-cyan-400">
        {{ result.threat_percentage }}%
      </span>
      <span class="mb-2 text-xs text-slate-500">
        Estimated threat score
      </span>
    </div>

    <div class="mt-5 h-3 overflow-hidden rounded-full bg-slate-800">
      <div
        class="h-full rounded-full bg-cyan-400 transition-all duration-700"
        :style="{
          width: `${Math.min(100, Math.max(0, Number(result.threat_percentage) || 0))}%`
        }"
      ></div>
    </div>

    <p class="mt-3 text-xs text-slate-400">
      Calculation: 50% AI/ML + 50% Cybersecurity
    </p>
  </div>

  <!-- Individual Engine Scores -->
  <div class="grid grid-cols-1 gap-4 md:grid-cols-2">

    <!-- AI/ML -->
    <div class="rounded-xl border border-cyan-400/20 bg-[#091422] p-5">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold text-cyan-400">
          AI/ML Engine
        </h3>
        <span class="text-xs text-slate-500">50% Weight</span>
      </div>

      <p class="mt-4 text-3xl font-bold text-white">
        {{ result.engine_scores?.aiml_threat_score ?? 0 }}%
      </p>

      <div class="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
        <div
          class="h-full rounded-full bg-cyan-400"
          :style="{
            width: `${Math.min(100, Math.max(0, Number(result.engine_scores?.aiml_threat_score) || 0))}%`
          }"
        ></div>
      </div>

      <div class="mt-5 space-y-2 text-sm">
        <p class="text-slate-400">
          Prediction:
          <span class="font-semibold text-white">
            {{ result.aiml_engine?.prediction ?? 'N/A' }}
          </span>
        </p>

        <p class="text-slate-400">
          Selected Model:
          <span class="text-white">
            {{ result.aiml_engine?.selected_model ?? 'N/A' }}
          </span>
        </p>
      </div>

      <div class="mt-5">
        <p class="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Why AI/ML flagged this message
        </p>

        <ul
          v-if="result.aiml_engine?.reasons?.length"
          class="space-y-2"
        >
          <li
            v-for="(reason, index) in result.aiml_engine.reasons"
            :key="index"
            class="rounded-lg bg-slate-800/60 p-3 text-xs leading-5 text-slate-300"
          >
            {{ reason }}
          </li>
        </ul>
      </div>
    </div>

    <!-- Cybersecurity -->
    <div class="rounded-xl border border-emerald-400/20 bg-[#091422] p-5">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold text-emerald-400">
          Cybersecurity Engine
        </h3>
        <span class="text-xs text-slate-500">50% Weight</span>
      </div>

      <p class="mt-4 text-3xl font-bold text-white">
        {{ result.engine_scores?.cybersecurity_threat_score ?? 0 }}%
      </p>

      <div class="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
        <div
          class="h-full rounded-full bg-emerald-400"
          :style="{
            width: `${Math.min(100, Math.max(0, Number(result.engine_scores?.cybersecurity_threat_score) || 0))}%`
          }"
        ></div>
      </div>

      <div class="mt-5 space-y-2 text-sm">
        <p class="text-slate-400">
          Rule Score:
          <span class="text-white">
            {{ result.cybersecurity_engine?.rule_score ?? 0 }}%
          </span>
        </p>

        <p class="text-slate-400">
          Unusual Message:
          <span class="text-white">
            {{ result.cybersecurity_engine?.anomaly?.is_unusual ? 'Yes' : 'No' }}
          </span>
        </p>
      </div>

      <div class="mt-5">
        <p class="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
          Why Cybersecurity flagged this message
        </p>

        <ul
          v-if="result.cybersecurity_engine?.reasons?.length"
          class="space-y-2"
        >
          <li
            v-for="(reason, index) in result.cybersecurity_engine.reasons"
            :key="index"
            class="rounded-lg bg-slate-800/60 p-3 text-xs leading-5 text-slate-300"
          >
            {{ reason }}
          </li>
        </ul>

        <p v-else class="text-xs text-slate-500">
          No configured cybersecurity rule was triggered.
        </p>
      </div>
    </div>
  </div>

  <!-- Detailed Security Findings -->
  <div class="rounded-xl border border-slate-800 bg-[#091422] p-5">
    <h3 class="font-semibold text-white">
      Detected Security Indicators
    </h3>

    <div
      v-if="result.cybersecurity_engine?.findings?.length"
      class="mt-4 space-y-3"
    >
      <div
        v-for="(finding, index) in result.cybersecurity_engine.findings"
        :key="index"
        class="flex items-start justify-between gap-4 rounded-lg border border-slate-800 bg-[#101d2d] p-3"
      >
        <div>
          <p class="text-sm font-medium text-white">
            {{ finding.indicator.replaceAll('_', ' ') }}
          </p>
          <p class="mt-1 text-xs text-slate-400">
            {{ finding.reason }}
          </p>
        </div>

        <span class="shrink-0 text-xs font-semibold text-amber-400">
          +{{ finding.points }} points
        </span>
      </div>
    </div>

    <p v-else class="mt-3 text-sm text-slate-500">
      No rule-based security indicators detected.
    </p>
  </div>

  <!-- Anomaly Information -->
  <div class="rounded-xl border border-slate-800 bg-[#091422] p-5">
    <h3 class="font-semibold text-white">
      Anomaly Detection
    </h3>

    <p class="mt-3 text-sm text-slate-300">
      {{ result.cybersecurity_engine?.anomaly?.explanation ?? 'No anomaly information returned.' }}
    </p>

    <p class="mt-2 text-xs text-slate-500">
      Unusual messages are not automatically malicious.
    </p>
  </div>

  <!-- Recommended Actions -->
  <div class="rounded-xl border border-amber-400/20 bg-amber-400/5 p-5">
    <h3 class="font-semibold text-amber-400">
      Recommended Actions
    </h3>

    <ul class="mt-3 space-y-2">
      <li
        v-for="(action, index) in result.recommended_actions || []"
        :key="index"
        class="flex gap-2 text-sm text-slate-300"
      >
        <span class="text-amber-400">•</span>
        {{ action }}
      </li>
    </ul>
  </div>

  <!-- Disclaimer -->
  <p class="text-xs leading-5 text-slate-500">
    {{ result.disclaimer }}
  </p>
</div>

    </div>
  </div>
</template>
 