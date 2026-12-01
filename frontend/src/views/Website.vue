
<script setup lang="ts">
import { ref, computed } from 'vue'

const website_url = ref('https://')
const requested_information = ref<string[]>([])
const additional_details = ref('')

const isAnalyzing = ref(false)
const error = ref('')
const result = ref<any>(null)

const informationOptions = [
  'Username / Email Address',
  'Password / Login Credentials',
  'OTP / Verification Code',
  'Mobile Number',
  'Personal Information',
  'Bank Account Details',
  'Debit / Credit Card Details',
  'UPI ID / Payment Information',
  'Identity Documents (Aadhaar / PAN)',
  'File Download / Application Installation',
  'Browser Permissions (Camera / Microphone / Location)',
  'Other / Not Sure'
]

const canAnalyze = computed(() => {
  return (
    website_url.value.trim().length > 0 &&
    website_url.value.trim() !== 'https://' &&
    !isAnalyzing.value
  )
})

const analyzedUrl = computed(() => {
  try {
    return new URL(result.value?.url || website_url.value.trim())
  } catch {
    return null
  }
})

const connectionStatus = computed(() => {
  const protocol = analyzedUrl.value?.protocol

  if (!protocol) return 'Not checked'

  if (protocol === 'https:') {
    return 'HTTPS - Encrypted connection'
  }

  if (protocol === 'http:') {
    return 'HTTP - Not encrypted by HTTPS'
  }

  if (protocol === 'ftp:') {
    return 'FTP - Non-HTTPS protocol'
  }

  if (protocol === 'ftps:') {
    return 'FTPS - Non-HTTPS protocol'
  }

  return 'Unsupported protocol'
})

const connectionIsSecure = computed(() => {
  return analyzedUrl.value?.protocol === 'https:'
})

const domainVerificationStatus = computed(() => {
  const report = result.value

  if (!report) return 'Not checked'

  if (report.domain_verification_status) {
    return report.domain_verification_status
  }

  if (report.domain_verified === true) {
    return 'Verified'
  }

  if (report.domain_verified === false) {
    return 'Unverified'
  }

  return 'Not checked by backend'
})

const domainIsUnverified = computed(() => {
  return String(domainVerificationStatus.value)
    .toLowerCase()
    .includes('unverified')
})

const domainIsVerified = computed(() => {
  const status = String(domainVerificationStatus.value).toLowerCase()

  return status.includes('verified') && !status.includes('unverified')
})

function clearResult() {
  result.value = null
  error.value = ''
}

function toggleInformation(item: string) {
  if (requested_information.value.includes(item)) {
    requested_information.value =
      requested_information.value.filter(value => value !== item)
  } else {
    if (requested_information.value.length >= 3) {
      error.value = 'You can select a maximum of 3 information types.'
      return
    }

    requested_information.value.push(item)
  }

  error.value = ''
  clearResult()
}

function getRiskColor(verdict: string) {
  const value = String(verdict || '').toLowerCase()

  if (
    value.includes('high') ||
    value.includes('malicious') ||
    value.includes('danger')
  ) {
    return 'text-rose-400 bg-rose-500/10 border-rose-500/30'
  }

  if (value.includes('medium') || value.includes('suspicious')) {
    return 'text-amber-400 bg-amber-500/10 border-amber-500/30'
  }

  if (
    value.includes('low') ||
    value.includes('safe') ||
    value.includes('benign')
  ) {
    return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30'
  }

  return 'text-cyan-400 bg-cyan-500/10 border-cyan-500/30'
}

function getScoreColor(score: number) {
  if (score >= 75) return 'text-rose-400'
  if (score >= 40) return 'text-amber-400'
  return 'text-emerald-400'
}

function getScoreBarColor(score: number) {
  if (score >= 75) return 'bg-rose-500'
  if (score >= 40) return 'bg-amber-500'
  return 'bg-emerald-500'
}

function normalizeScore(value: any): number {
  const score = Number(value ?? 0)

  if (!Number.isFinite(score)) return 0

  return Math.min(100, Math.max(0, score))
}


function normalizeList(value: any): any[] {
  if (Array.isArray(value)) return value

  if (typeof value === 'string' && value.trim()) {
    const text = value.trim()

    // Handle JSON-formatted arrays returned as strings
    try {
      const parsed = JSON.parse(text)

      if (Array.isArray(parsed)) return parsed
      if (typeof parsed === 'string') return [parsed]

      return [parsed]
    } catch {
      return [text]
    }
  }

  return []
}


function pretty(value: any): string {
  if (value === null || value === undefined || value === '') {
    return 'Not available'
  }

  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2)
  }

  return String(value)
}

function getFindingTitle(item: any): string {
  if (typeof item === 'string') return item

  return (
    item?.indicator ||
    item?.name ||
    item?.category ||
    item?.title ||
    'Security Indicator'
  )
}

function getFindingReason(item: any): string {
  if (typeof item === 'string') return ''

  return (
    item?.reason ||
    item?.description ||
    item?.details ||
    item?.evidence ||
    ''
  )
}

function getDomain(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    return 'Unable to extract domain'
  }
}

async function analyzeWebsite() {
  clearResult()

  const url = website_url.value.trim()

  if (!url) {
    error.value = 'Please enter a website URL.'
    return
  }

  try {
    const parsedUrl = new URL(url)

    const allowedProtocols = [
      'http:',
      'https:',
      'ftp:',
      'ftps:'
    ]

    if (!allowedProtocols.includes(parsedUrl.protocol.toLowerCase())) {
      error.value =
        'Unsupported URL protocol. Use HTTP, HTTPS, FTP or FTPS.'
      return
    }

    if (!parsedUrl.hostname || !parsedUrl.hostname.includes('.')) {
      error.value = 'Please enter a valid website domain.'
      return
    }
  } catch {
    error.value =
      'Please enter a valid URL, including https://, http://, ftp:// or ftps://.'
    return
  }

  isAnalyzing.value = true

  try {
    const response = await fetch(
      'http://localhost:8000/api/website/analyze',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          url,
          requested_information: requested_information.value,
          additional_details: additional_details.value.trim()
        })
      }
    )

    const data = await response.json()

    if (!response.ok || data.success === false) {
      throw new Error(
        data.error || `Website analysis failed (${response.status}).`
      )
    }

    const report = data.report ?? data

    // AI/ML score
    const aiScore = normalizeScore(
      report.ai_ml_score ??
      report.engine_scores?.ai_ml ??
      0
    )

    // Cybersecurity score
    const cyberScore = normalizeScore(
      report.cybersecurity_score ??
      report.engine_scores?.cybersecurity ??
      0
    )

    // Combined score
    const finalScore = normalizeScore(
      report.final_threat_score ??
      report.threat_score ??
      report.overall_score ??
      ((aiScore + cyberScore) / 2)
    )

    const verdict =
      report.risk_level ||
      report.classification ||
      report.verdict ||
      (finalScore >= 75
        ? 'High Risk'
        : finalScore >= 40
          ? 'Medium Risk'
          : 'Low Risk')

    result.value = {
      ...report,

      finalScore,
      aiScore,
      cyberScore,
      verdict,

      findings: normalizeList(
        report.findings ??
        report.detected_indicators ??
        report.security_findings ??
        report.indicators
      ),

      actions: normalizeList(
        report.recommended_actions ??
        report.actions ??
        report.recommendations
      ),

      aiReasons: normalizeList(
  report.ai_ml_reason ||
  report.ai_reason ||
  'AI/ML analysis details returned by the backend.'
),

cyberReasons: normalizeList(
  report.cybersecurity_reason ||
  'Cybersecurity analysis details returned by the backend.'
)
    }

  } catch (err: any) {
    error.value =
      err.message || 'Unable to analyze the website. Please try again.'
  } finally {
    isAnalyzing.value = false
  }
}
</script>

<template>
  <div class="min-h-screen bg-[#08111f] text-slate-100 px-4 py-8 sm:px-6 lg:px-8">

    <div class="max-w-6xl mx-auto space-y-8">

      <!-- HEADER -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">

        <div>
          <div class="flex items-center gap-2 mb-2">
            <div class="h-9 w-9 rounded-xl bg-cyan-500/10 border border-cyan-400/20 flex items-center justify-center">
              <span class="text-cyan-400 text-lg">⌁</span>
            </div>

            <span class="text-cyan-400 text-xs font-bold tracking-[0.25em]">
              SENTINEL AI
            </span>
          </div>

          <h1 class="text-2xl sm:text-3xl font-bold tracking-tight">
            Website Security Analysis
          </h1>

          <p class="text-slate-400 text-sm mt-2">
            Detect suspicious websites, deceptive URLs and unsafe information requests.
          </p>
        </div>

        <div class="px-4 py-2 rounded-xl border border-cyan-500/20 bg-cyan-500/5">
          <p class="text-[10px] text-cyan-400 font-bold tracking-widest">
            THREAT INTELLIGENCE
          </p>
          <p class="text-xs text-slate-400 mt-1">
            WEBSITE ANALYSIS MODULE
          </p>
        </div>

      </div>

      <!-- MAIN FORM -->
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">

        <div class="lg:col-span-2 rounded-2xl border border-slate-700/70 bg-[#101c2d] p-5 sm:p-7 space-y-6">

          <div>
            <h2 class="text-lg font-semibold">
              Website Investigation
            </h2>
            <p class="text-sm text-slate-400 mt-1">
              Enter a website URL and identify the information it requests.
            </p>
          </div>

          <!-- WEBSITE URL -->
          <div class="space-y-2">

            <label class="text-sm font-semibold text-slate-200">
              Website URL
              <span class="text-rose-400">*</span>
            </label>

            <div class="relative">
              <div class="absolute inset-y-0 left-0 flex items-center pl-4 text-cyan-400">
                <span>↗</span>
              </div>

              <input
                v-model="website_url"
                @input="clearResult"
                type="text"
                placeholder="https://example.com"
                class="w-full bg-[#08111f] border border-slate-700 rounded-xl pl-11 pr-4 py-3.5 text-sm text-white placeholder-slate-500 outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/30 transition"
              />
            </div>

            <p class="text-xs text-slate-500">
              Supported protocols: HTTP, HTTPS, FTP and FTPS.
            </p>

          </div>

          <!-- INFORMATION REQUESTED -->
          <div class="space-y-3">

            <div>
              <label class="text-sm font-semibold text-slate-200">
                What information is this website asking for?
              </label>

              <p class="text-xs text-slate-400 mt-1">
                Select up to 3 applicable options.
              </p>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">

              <label
                v-for="item in informationOptions"
                :key="item"
                class="flex items-start gap-3 p-3 rounded-xl border cursor-pointer transition"
                :class="requested_information.includes(item)
                  ? 'border-cyan-400/50 bg-cyan-500/10'
                  : 'border-slate-700 bg-[#08111f] hover:border-slate-500'"
              >

                <input
                  type="checkbox"
                  :checked="requested_information.includes(item)"
                  @change="toggleInformation(item)"
                  class="mt-0.5 accent-cyan-400"
                />

                <span class="text-sm text-slate-300">
                  {{ item }}
                </span>

              </label>

            </div>

            <p class="text-xs text-slate-500">
              Selected: {{ requested_information.length }} / 3 information types
            </p>

          </div>

          <!-- ADDITIONAL DETAILS -->
          <div class="space-y-2">

            <label class="text-sm font-semibold text-slate-200">
              Additional Information
              <span class="text-slate-500 font-normal">(Optional)</span>
            </label>

            <textarea
              v-model="additional_details"
              @input="clearResult"
              rows="4"
              placeholder="Describe what the website is asking you to do. Example: It says my account will be blocked unless I verify my bank details..."
              class="w-full resize-y bg-[#08111f] border border-slate-700 rounded-xl px-4 py-3 text-sm text-white placeholder-slate-500 outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/30 transition"
            ></textarea>

          </div>

          <!-- ERROR -->
          <div
            v-if="error"
            class="p-4 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-300 text-sm"
          >
            {{ error }}
          </div>

          <!-- ANALYZE BUTTON -->
          <button
            @click="analyzeWebsite"
            :disabled="!canAnalyze"
            class="w-full py-4 rounded-xl font-bold text-sm tracking-wider transition flex items-center justify-center gap-3"
            :class="canAnalyze
              ? 'bg-cyan-500 hover:bg-cyan-400 text-[#08111f]'
              : 'bg-slate-700 text-slate-400 cursor-not-allowed'"
          >

            <span
              v-if="isAnalyzing"
              class="h-5 w-5 border-2 border-slate-400 border-t-transparent rounded-full animate-spin"
            ></span>

            <span v-else>⌕</span>

            {{ isAnalyzing ? 'ANALYZING WEBSITE...' : 'ANALYZE WEBSITE' }}

          </button>

          <p class="text-center text-xs text-slate-500">
            Do not enter passwords, OTPs, payment credentials or other sensitive values.
          </p>

        </div>

        <!-- RIGHT SIDE INFORMATION -->
        <div class="space-y-5">

          <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-5">

            <h3 class="font-semibold text-sm mb-4">
              Investigation Overview
            </h3>

            <div class="space-y-4">

              <div class="flex items-center gap-3">
                <div class="h-9 w-9 rounded-lg bg-cyan-500/10 text-cyan-400 flex items-center justify-center">
                  ↗
                </div>
                <div>
                  <p class="text-sm font-medium">URL Inspection</p>
                  <p class="text-xs text-slate-500">Domain and URL structure</p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="h-9 w-9 rounded-lg bg-emerald-500/10 text-emerald-400 flex items-center justify-center">
                  ◈
                </div>
                <div>
                  <p class="text-sm font-medium">Information Requests</p>
                  <p class="text-xs text-slate-500">Sensitive data requests</p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="h-9 w-9 rounded-lg bg-amber-500/10 text-amber-400 flex items-center justify-center">
                  ⌕
                </div>
                <div>
                  <p class="text-sm font-medium">Threat Intelligence</p>
                  <p class="text-xs text-slate-500">Suspicious indicators</p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="h-9 w-9 rounded-lg bg-purple-500/10 text-purple-400 flex items-center justify-center">
                  ◉
                </div>
                <div>
                  <p class="text-sm font-medium">Security Report</p>
                  <p class="text-xs text-slate-500">Threat score and reasoning</p>
                </div>
              </div>

            </div>

          </div>

          <div class="rounded-2xl border border-cyan-500/20 bg-cyan-500/5 p-5">

            <h3 class="text-sm font-semibold text-cyan-300 mb-2">
              Security Reminder
            </h3>

            <p class="text-xs leading-6 text-slate-400">
              A website may look legitimate while attempting to collect sensitive information.
              Always verify the domain before sharing personal or financial details.
              HTTPS alone does not guarantee that a website is trustworthy.
            </p>

          </div>

          <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-5">

            <h3 class="text-sm font-semibold mb-2">
              Analysis Method
            </h3>

            <p class="text-xs leading-6 text-slate-400">
              SENTINEL AI combines URL inspection, machine learning and cybersecurity rules
              to identify potentially suspicious website characteristics.
            </p>

            <div class="flex flex-wrap gap-2 mt-4">
              <span class="text-[10px] px-2 py-1 rounded-md bg-cyan-500/10 text-cyan-300">
                AI / ML
              </span>
              <span class="text-[10px] px-2 py-1 rounded-md bg-emerald-500/10 text-emerald-300">
                CYBERSECURITY
              </span>
            </div>

          </div>

        </div>

      </div>

      <!-- ANALYSIS REPORT -->
      <div v-if="result" class="space-y-6">

        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <p class="text-xs font-bold tracking-widest text-cyan-400">
              THREAT INTELLIGENCE REPORT
            </p>
            <h2 class="text-xl font-bold mt-1">
              Website Analysis Results
            </h2>
          </div>

          <span
            class="w-fit px-4 py-2 rounded-full border text-xs font-bold"
            :class="getRiskColor(result.verdict)"
          >
            {{ result.verdict }}
          </span>
        </div>

        <!-- OVERALL SCORE -->
        <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-6">

          <div class="flex flex-col sm:flex-row justify-between gap-4">

            <div>
              <p class="text-sm text-slate-400">
                Overall Website Threat Score
              </p>

              <p
                class="text-5xl font-bold mt-2"
                :class="getScoreColor(result.finalScore)"
              >
                {{ result.finalScore.toFixed(1) }}%
              </p>

              <p class="text-xs text-slate-500 mt-2">
                Final calculated threat assessment
              </p>
            </div>

            <div class="text-sm text-slate-400 sm:text-right">
              <p class="text-xs text-slate-500">ANALYZED DOMAIN</p>
              <p class="text-white font-medium mt-1 break-all">
                {{ result.domain || getDomain(website_url) }}
              </p>
            </div>

          </div>

          <div class="mt-6 h-3 rounded-full bg-slate-700 overflow-hidden">
            <div
              class="h-full rounded-full transition-all duration-700"
              :class="getScoreBarColor(result.finalScore)"
              :style="{ width: `${result.finalScore}%` }"
            ></div>
          </div>

        </div>

        <!-- ENGINE SCORES -->
        <div class="grid grid-cols-1 md:grid-cols-2 gap-5">

          <!-- AI/ML -->
          <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-5">

            <div class="flex justify-between items-center">
              <h3 class="font-semibold">AI / ML Engine</h3>
              <span class="text-xs text-cyan-400">50% Weight</span>
            </div>

            <p
              class="text-3xl font-bold mt-4"
              :class="getScoreColor(result.aiScore)"
            >
              {{ result.aiScore.toFixed(1) }}%
            </p>

            <div class="h-2 rounded-full bg-slate-700 mt-4 overflow-hidden">
              <div
                class="h-full rounded-full bg-cyan-400"
                :style="{ width: `${result.aiScore}%` }"
              ></div>
            </div>

            <div class="mt-4 space-y-2">
  <p class="text-xs font-semibold text-cyan-400">
    AI / ML ANALYSIS REASONS
  </p>

  <div
    v-for="(reason, index) in result.aiReasons"
    :key="index"
    class="flex items-start gap-2 text-sm text-slate-400 leading-6"
  >
    <span class="text-cyan-400 mt-0.5">•</span>
    <span>{{ typeof reason === 'string' ? reason : getFindingReason(reason) || getFindingTitle(reason) }}</span>
  </div>
</div>

          </div>

          <!-- CYBERSECURITY -->
          <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-5">

            <div class="flex justify-between items-center">
              <h3 class="font-semibold">Cybersecurity Engine</h3>
              <span class="text-xs text-emerald-400">50% Weight</span>
            </div>

            <p
              class="text-3xl font-bold mt-4"
              :class="getScoreColor(result.cyberScore)"
            >
              {{ result.cyberScore.toFixed(1) }}%
            </p>

            <div class="h-2 rounded-full bg-slate-700 mt-4 overflow-hidden">
              <div
                class="h-full rounded-full bg-emerald-400"
                :style="{ width: `${result.cyberScore}%` }"
              ></div>
            </div>

            <div class="mt-4 space-y-2">
  <p class="text-xs font-semibold text-emerald-400">
    CYBERSECURITY ANALYSIS REASONS
  </p>

  <div
    v-for="(reason, index) in result.cyberReasons"
    :key="index"
    class="flex items-start gap-2 text-sm text-slate-400 leading-6"
  >
    <span class="text-emerald-400 mt-0.5">•</span>
    <span>{{ typeof reason === 'string' ? reason : getFindingReason(reason) || getFindingTitle(reason) }}</span>
  </div>
</div>

          </div>

        </div>

        <!-- WEBSITE SECURITY DETAILS -->
        <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-6">

          <h3 class="font-semibold mb-4">
            Website Security Details
          </h3>

          <div class="space-y-4 text-sm">

            <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
              <span class="text-slate-400">Website URL</span>
              <span class="text-slate-200 break-all">
                {{ result.url || website_url }}
              </span>
            </div>

            <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
              <span class="text-slate-400">Domain</span>
              <span class="text-slate-200 break-all">
                {{ result.domain || getDomain(website_url) }}
              </span>
            </div>

            <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
              <span class="text-slate-400">Connection Security</span>

              <span
                class="font-medium"
                :class="connectionIsSecure
                  ? 'text-emerald-400'
                  : 'text-rose-400'"
              >
                {{ connectionStatus }}
              </span>
            </div>

            <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
              <span class="text-slate-400">Domain Verification</span>

              <span
                class="font-medium"
                :class="domainIsVerified
                  ? 'text-emerald-400'
                  : domainIsUnverified
                    ? 'text-rose-400'
                    : 'text-amber-400'"
              >
                {{ domainVerificationStatus }}
              </span>
            </div>

            <div class="flex flex-col sm:flex-row sm:justify-between gap-1">
              <span class="text-slate-400">URL Reputation</span>
              <span class="text-slate-200">
                {{ pretty(result.url_reputation ?? result.reputation_status ?? 'Not checked') }}
              </span>
            </div>

          </div>

          <!-- NON-HTTPS WARNING -->
          <div
            v-if="!connectionIsSecure"
            class="mt-5 p-4 rounded-xl border border-rose-500/30 bg-rose-500/10"
          >
            <p class="text-sm font-semibold text-rose-400">
              ⚠ Non-HTTPS Connection
            </p>

            <p class="text-xs text-slate-400 mt-2 leading-5">
              This website does not use HTTPS. Information exchanged with
              the website may not be protected by HTTPS encryption.
            </p>
          </div>

          <!-- UNVERIFIED DOMAIN WARNING -->
          <div
            v-if="domainIsUnverified"
            class="mt-3 p-4 rounded-xl border border-amber-500/30 bg-amber-500/10"
          >
            <p class="text-sm font-semibold text-amber-400">
              ⚠ Unverified Website
            </p>

            <p class="text-xs text-slate-400 mt-2 leading-5">
              This domain is not present in the locally verified domain list.
              Its legitimacy has not been established. Verify the website
              before sharing sensitive information.
            </p>
          </div>

        </div>

        <!-- INFORMATION REQUESTED -->
        <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-6">

          <h3 class="font-semibold mb-4">
            Information Requested by Website
          </h3>

          <div
            v-if="requested_information.length"
            class="flex flex-wrap gap-2"
          >
            <span
              v-for="item in requested_information"
              :key="item"
              class="px-3 py-2 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-cyan-300 text-xs"
            >
              {{ item }}
            </span>
          </div>

          <p v-else class="text-sm text-slate-500">
            No information types were selected.
          </p>

          <p
            v-if="additional_details"
            class="text-sm text-slate-400 mt-4"
          >
            {{ additional_details }}
          </p>

        </div>

        <!-- FINDINGS -->
        <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-6">

          <h3 class="font-semibold mb-4">
            Detected Security Indicators
          </h3>

          <div
            v-if="result.findings.length"
            class="space-y-3"
          >

            <div
              v-for="(item, index) in result.findings"
              :key="index"
              class="p-4 rounded-xl border border-slate-700 bg-[#08111f]"
            >

              <p class="text-sm font-semibold text-slate-200">
                {{ getFindingTitle(item) }}
              </p>

              <p
                v-if="getFindingReason(item)"
                class="text-xs text-slate-400 mt-2 leading-5"
              >
                {{ getFindingReason(item) }}
              </p>

            </div>

          </div>

          <p v-else class="text-sm text-slate-500">
            No security indicators were returned by the analysis.
          </p>

        </div>

        <!-- RECOMMENDATIONS -->
        <div class="rounded-2xl border border-slate-700/70 bg-[#101c2d] p-6">

          <h3 class="font-semibold mb-4">
            Recommended Actions
          </h3>

          <div
            v-if="result.actions.length"
            class="space-y-3"
          >

            <div
              v-for="(action, index) in result.actions"
              :key="index"
              class="flex items-start gap-3 text-sm text-slate-300"
            >
              <span class="text-emerald-400 mt-0.5">✓</span>

              <span>
                {{
                  typeof action === 'string'
                    ? action
                    : getFindingReason(action) || getFindingTitle(action)
                }}
              </span>
            </div>

          </div>

          <p v-else class="text-sm text-slate-500">
            No recommended actions were returned.
          </p>

        </div>

        <p class="text-center text-xs text-slate-500 pb-4">
          SENTINEL AI provides automated security assessments. A low-risk
          result does not guarantee that a website is safe. HTTPS alone
          does not establish website legitimacy.
        </p>

      </div>

    </div>

  </div>
</template>
