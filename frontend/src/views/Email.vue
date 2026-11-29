
<script setup lang="ts">
import { ref, computed } from 'vue'

const email_address = ref('')
const message = ref('')
const isAnalyzing = ref(false)
const error = ref('')
const result = ref<any>(null)

const canAnalyze = computed(() => {
  return (
    email_address.value.trim().length > 0 &&
    message.value.trim().length > 0 &&
    !isAnalyzing.value
  )
})

function resetForm() {
  email_address.value = ''
  message.value = ''
  error.value = ''
  result.value = null
}

async function analyzeEmail() {
  if (!email_address.value.trim()) {
    error.value = 'Please enter the sender email address.'
    return
  }

  const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

  if (!emailPattern.test(email_address.value.trim())) {
    error.value = 'Please enter a valid email address.'
    return
  }

  if (!message.value.trim()) {
    error.value = 'Please paste the email message.'
    return
  }

  isAnalyzing.value = true
  error.value = ''
  result.value = null

  try {
    const response = await fetch(
      'http://localhost:8000/api/email/analyze',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email_address: email_address.value.trim(),
          message: message.value.trim()
        })
      }
    )

    const data = await response.json()

    if (!response.ok || !data.success) {
      throw new Error(data.error || 'Email analysis failed.')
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

const threatPercentage = computed(() => {
  return Number(
    result.value?.threat_percentage ??
    result.value?.final_threat_score ??
    0
  )
})

const verdict = computed(() => {
  return result.value?.verdict ?? 'Analysis Complete'
})

const aimlScore = computed(() => {
  return Number(result.value?.engine_scores?.aiml_threat_score ?? 0)
})

const cyberScore = computed(() => {
  return Number(
    result.value?.engine_scores?.cybersecurity_threat_score ?? 0
  )
})
</script>

<template>
  <div class="min-h-screen bg-[#08111f] px-6 py-8 text-slate-200">

    <div class="mx-auto max-w-6xl">

      <!-- Page Header -->
      <div class="mb-8 flex flex-wrap items-center justify-between gap-4">

        <div>
          <div class="mb-2 flex items-center gap-2 text-sm text-cyan-400">
            <span class="h-2 w-2 rounded-full bg-cyan-400"></span>
            CHANNEL ANALYSIS / EMAIL
          </div>

          <h1 class="text-3xl font-bold tracking-tight text-white">
            Email Intelligence
          </h1>

          <p class="mt-2 text-sm text-slate-400">
            Analyze suspicious emails using AI-powered threat detection.
          </p>
        </div>

        <div class="flex items-center gap-2 rounded-full border
          border-emerald-500/20 bg-emerald-500/10 px-4 py-2
          text-xs font-semibold text-emerald-400">

          <span class="h-2 w-2 rounded-full bg-emerald-400"></span>
          ANALYSIS MODULE
        </div>

      </div>

      <div class="grid grid-cols-1 gap-6 lg:grid-cols-3">

        <!-- Main Input Section -->
        <div class="space-y-6 lg:col-span-2">

          <div class="rounded-2xl border border-slate-800
            bg-[#101d2d] p-6">

            <div class="mb-6">
              <h2 class="text-lg font-semibold text-white">
                Email Investigation
              </h2>

              <p class="mt-1 text-xs text-slate-400">
                Enter the sender's email address and paste the email content.
              </p>
            </div>

            <!-- Sender Email Address -->
            <div class="mb-6">

              <label class="mb-2 block text-sm font-medium text-slate-300">
                Sender Email Address
              </label>

              <input
                v-model="email_address"
                type="email"
                maxlength="254"
                placeholder="example@domain.com"
                class="w-full rounded-xl border border-slate-700
                  bg-[#091422] p-3 text-sm text-white outline-none
                  transition focus:border-cyan-400"
              />

              <p class="mt-2 text-xs text-slate-500">
                Enter the email address from which the email was received.
              </p>

            </div>

            <!-- Email Message -->
            <div class="space-y-3">

              <label class="text-sm font-medium text-slate-300">
                Email Message Content
              </label>

              <textarea
                v-model="message"
                rows="12"
                maxlength="20000"
                placeholder="Paste the complete email here. You can include the subject, sender's message and other email content..."
                class="w-full resize-y rounded-xl border border-slate-700
                  bg-[#091422] p-4 text-sm leading-6 text-slate-200
                  outline-none transition placeholder:text-slate-600
                  focus:border-cyan-400 focus:ring-2
                  focus:ring-cyan-400/10"
              ></textarea>

              <div class="flex justify-between text-xs text-slate-500">
                <span>
                  Enter the complete email for better analysis.
                </span>

                <span>
                  {{ message.length }}/20000
                </span>
              </div>

            </div>

            <!-- Error -->
            <div
              v-if="error"
              class="mt-5 rounded-xl border border-rose-500/20
                bg-rose-500/10 p-3 text-sm text-rose-400"
            >
              {{ error }}
            </div>

            <!-- Analyze and Reset Buttons -->
            <div class="mt-6 flex flex-wrap gap-3">

              <button
                @click="analyzeEmail"
                :disabled="!canAnalyze"
                class="flex flex-1 items-center justify-center gap-3
                  rounded-xl bg-cyan-400 py-4 text-sm font-bold
                  text-[#08111f] shadow-lg shadow-cyan-400/10
                  transition hover:bg-cyan-300
                  disabled:cursor-not-allowed disabled:opacity-40"
              >

                <svg
                  v-if="isAnalyzing"
                  class="h-5 w-5 animate-spin"
                  fill="none"
                  viewBox="0 0 24 24"
                >
                  <circle
                    class="opacity-25"
                    cx="12"
                    cy="12"
                    r="10"
                    stroke="currentColor"
                    stroke-width="4"
                  />

                  <path
                    class="opacity-75"
                    fill="currentColor"
                    d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z"
                  />
                </svg>

                {{ isAnalyzing ? 'Analyzing Email...' : 'Analyze Email' }}

              </button>

              <button
                @click="resetForm"
                class="rounded-xl border border-slate-700
                  px-6 py-4 text-sm font-semibold text-slate-300
                  transition hover:bg-slate-800"
              >
                Reset
              </button>

            </div>

          </div>
        </div>

        <!-- Right Side Information -->
        <div class="space-y-6">

          <!-- Analysis Overview -->
          <div class="rounded-2xl border border-slate-800
            bg-[#101d2d] p-5">

            <h3 class="font-semibold text-white">
              Analysis Overview
            </h3>

            <p class="mt-2 text-xs leading-5 text-slate-400">
              Your email will be examined by the AI/ML detection engine
              and the cybersecurity rule engine.
            </p>

            <div class="mt-5 space-y-4">

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">01</span>
                </div>

                <div>
                  <p class="text-sm font-medium text-white">
                    Email Analysis
                  </p>
                  <p class="text-xs text-slate-500">
                    Sender and message inspection
                  </p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">02</span>
                </div>

                <div>
                  <p class="text-sm font-medium text-white">
                    AI/ML Detection
                  </p>
                  <p class="text-xs text-slate-500">
                    Trained model classification
                  </p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">03</span>
                </div>

                <div>
                  <p class="text-sm font-medium text-white">
                    Cybersecurity
                  </p>
                  <p class="text-xs text-slate-500">
                    Social engineering detection
                  </p>
                </div>
              </div>

              <div class="flex items-center gap-3">
                <div class="rounded-lg bg-cyan-400/10 p-2 text-cyan-400">
                  <span class="text-sm">04</span>
                </div>

                <div>
                  <p class="text-sm font-medium text-white">
                    Risk Assessment
                  </p>
                  <p class="text-xs text-slate-500">
                    Explainable threat score
                  </p>
                </div>
              </div>

            </div>
          </div>

          <!-- Privacy Notice -->
          <div class="rounded-2xl border border-cyan-400/20
            bg-cyan-400/5 p-5">

            <div class="mb-3 flex items-center gap-2 text-cyan-400">
              <span>ⓘ</span>
              <h3 class="text-sm font-semibold">
                Privacy Notice
              </h3>
            </div>

            <p class="text-xs leading-6 text-slate-400">
              Email messages may contain personal and confidential
              information. Only submit emails you are authorized to
              analyze. This module analyzes pasted content and does
              not access your email inbox.
            </p>

          </div>

        </div>
      </div>

      <!-- THREAT ANALYSIS REPORT -->
      <div
        v-if="result"
        class="mt-6 space-y-6 rounded-2xl border
          border-slate-800 bg-[#101d2d] p-6"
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

            <p class="mt-2 text-xs text-slate-500">
              Sender: {{ email_address }}
            </p>
          </div>

          <span
            class="rounded-full px-4 py-2 text-xs font-bold"
            :class="verdict === 'High Risk'
              ? 'bg-rose-500/10 text-rose-400'
              : verdict === 'Medium Risk'
                ? 'bg-amber-500/10 text-amber-400'
                : 'bg-emerald-500/10 text-emerald-400'"
          >
            {{ verdict }}
          </span>

        </div>

        <!-- Final Threat Score -->
        <div class="rounded-2xl border border-cyan-400/20
          bg-cyan-400/5 p-6">

          <p class="text-sm text-slate-400">
            Overall Threat Percentage
          </p>

          <div class="mt-2 flex items-end gap-2">

            <span class="text-5xl font-bold text-cyan-400">
              {{ threatPercentage }}%
            </span>

            <span class="mb-2 text-xs text-slate-500">
              Estimated threat score
            </span>

          </div>

          <div class="mt-5 h-3 overflow-hidden rounded-full bg-slate-800">
            <div
              class="h-full rounded-full bg-cyan-400 transition-all duration-700"
              :style="{
                width: `${Math.min(100, Math.max(0, threatPercentage))}%`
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
          <div class="rounded-xl border border-cyan-400/20
            bg-[#091422] p-5">

            <div class="flex items-center justify-between">
              <h3 class="font-semibold text-cyan-400">
                AI/ML Engine
              </h3>

              <span class="text-xs text-slate-500">
                50% Weight
              </span>
            </div>

            <p class="mt-4 text-3xl font-bold text-white">
              {{ aimlScore }}%
            </p>

            <div class="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
              <div
                class="h-full rounded-full bg-cyan-400"
                :style="{ width: `${Math.min(100, Math.max(0, aimlScore))}%` }"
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

              <p class="mb-2 text-xs font-semibold uppercase
                tracking-wide text-slate-500">
                Why AI/ML flagged this email
              </p>

              <ul
                v-if="result.aiml_engine?.reasons?.length"
                class="space-y-2"
              >

                <li
                  v-for="(reason, index) in result.aiml_engine.reasons"
                  :key="index"
                  class="rounded-lg bg-slate-800/60
                    p-3 text-xs leading-5 text-slate-300"
                >
                  {{ reason }}
                </li>

              </ul>

              <p v-else class="text-xs text-slate-500">
                No AI/ML explanation was returned.
              </p>

            </div>
          </div>

          <!-- Cybersecurity -->
          <div class="rounded-xl border border-emerald-400/20
            bg-[#091422] p-5">

            <div class="flex items-center justify-between">
              <h3 class="font-semibold text-emerald-400">
                Cybersecurity Engine
              </h3>

              <span class="text-xs text-slate-500">
                50% Weight
              </span>
            </div>

            <p class="mt-4 text-3xl font-bold text-white">
              {{ cyberScore }}%
            </p>

            <div class="mt-3 h-2 overflow-hidden rounded-full bg-slate-800">
              <div
                class="h-full rounded-full bg-emerald-400"
                :style="{ width: `${Math.min(100, Math.max(0, cyberScore))}%` }"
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
                  {{
                    result.cybersecurity_engine?.anomaly?.is_unusual
                      ? 'Yes'
                      : 'No'
                  }}
                </span>
              </p>

            </div>

            <div class="mt-5">

              <p class="mb-2 text-xs font-semibold uppercase
                tracking-wide text-slate-500">
                Why Cybersecurity flagged this email
              </p>

              <ul
                v-if="result.cybersecurity_engine?.reasons?.length"
                class="space-y-2"
              >

                <li
                  v-for="(reason, index) in result.cybersecurity_engine.reasons"
                  :key="index"
                  class="rounded-lg bg-slate-800/60
                    p-3 text-xs leading-5 text-slate-300"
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
        <div class="rounded-xl border border-slate-800
          bg-[#091422] p-5">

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
              class="flex items-start justify-between gap-4
                rounded-lg border border-slate-800
                bg-[#101d2d] p-3"
            >

              <div>
                <p class="text-sm font-medium text-white">
                  {{ finding.indicator }}
                </p>

                <p class="mt-1 text-xs text-slate-400">
                  {{ finding.reason }}
                </p>

                <p
                  v-if="finding.category"
                  class="mt-1 text-xs text-slate-500"
                >
                  Category: {{ finding.category }}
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
        <div class="rounded-xl border border-slate-800
          bg-[#091422] p-5">

          <h3 class="font-semibold text-white">
            Anomaly Detection
          </h3>

          <p class="mt-3 text-sm text-slate-300">
            {{
              result.cybersecurity_engine?.anomaly?.explanation
              ?? 'No anomaly information returned.'
            }}
          </p>

          <p class="mt-2 text-xs text-slate-500">
            Unusual messages are not automatically malicious.
          </p>

        </div>

        <!-- Recommended Actions -->
        <div class="rounded-xl border border-amber-400/20
          bg-amber-400/5 p-5">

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

        <!-- Model Metadata -->
        <div
          v-if="result.model_metadata"
          class="rounded-xl border border-slate-800
            bg-[#091422] p-5"
        >

          <h3 class="font-semibold text-white">
            Model Metadata
          </h3>

          <pre class="mt-3 overflow-x-auto whitespace-pre-wrap
            break-words text-xs leading-6 text-slate-400">{{ JSON.stringify(result.model_metadata, null, 2) }}</pre>

        </div>

        <!-- Disclaimer -->
        <p class="text-xs leading-5 text-slate-500">
          {{ result.disclaimer }}
        </p>

      </div>

    </div>
  </div>
</template>
