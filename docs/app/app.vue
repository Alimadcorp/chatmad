<script setup>
useHead({
  meta: [
    { name: 'viewport', content: 'width=device-width, initial-scale=1' }
  ],
  link: [
    { rel: 'icon', href: '/favicon.ico' }
  ],
  htmlAttrs: {
    lang: 'en'
  }
})

const title = 'Chatmad'
const description = 'An end-to-end encrypted, post-quantum post-compromise secure, cross-platform, lighweight and easy-to-use communication platform.'

useSeoMeta({
  title,
  description,
  ogTitle: title,
  ogDescription: description,
  ogImage: 'https://chat.alimad.co/assets/og.png',
  twitterCard: 'summary_large_image'
})
</script>

<template>
  <UApp>
    <div
      class="min-h-screen flex flex-col bg-black bg-linear-to-b from-neutral-200 to-neutral-50 dark:from-black dark:to-neutral-900">
      <header class="sticky top-0 z-50 w-full pointer-events-none">
        <div class="flex justify-between items-start w-full">
          <div
            class="pointer-events-auto relative rounded-br-2xl bg-neutral-400/50 dark:bg-neutral-800/50 text-neutral-900 dark:text-neutral-100 backdrop-blur-md px-5 py-2">
            <NuxtLink to="/" class="focus-visible:outline-3 outline-primary/25 rounded-md">
              <span class="text-lg font-bold hover:text-primary-800 dark:hover:text-primary-200 transition-all">Chatmad</span>
            </NuxtLink>
          </div>
          <nav
            class="pointer-events-auto relative hidden md:flex items-center gap-1 rounded-b-2xl bg-neutral-400/50 dark:bg-neutral-800/50 text-neutral-900 dark:text-neutral-100 backdrop-blur-md px-3 py-1.5">
            <UButton disabled=true to="/download" label="Download" color="neutral" variant="ghost" size="md" />
            <UButton disabled=true to="/docs" label="Docs" color="neutral" variant="ghost" size="md" />
            <UButton disabled=true to="/blog" label="Blog" color="neutral" variant="ghost" size="md" />
            <UButton disabled=true to="/about" label="About" color="neutral" variant="ghost" size="md" />
          </nav>
          <div
            class="pointer-events-auto relative flex items-center gap-1 rounded-bl-2xl bg-neutral-400/50 dark:bg-neutral-800/50 text-neutral-900 dark:text-neutral-100 backdrop-blur-md px-3 py-1.5">
            <UColorModeButton />
            <UButton to="https://github.com/Alimadcorp/chatmad" target="_blank" icon="i-simple-icons-github"
              aria-label="GitHub" color="neutral" variant="ghost" />
          </div>
        </div>
      </header>
      <!-- <UHeader>
        <template #left>
          <NuxtLink to="/" class="focus-visible:outline-3 outline-primary/25 rounded-md p-1 -ms-1">
            <h1 class="text-2xl font-bold">Chatmad</h1>
          </NuxtLink>
        </template>

<template #right>
          <UColorModeButton />

          <UButton to="https://github.com/Alimadcorp/chatmad" target="_blank" icon="i-simple-icons-github"
            aria-label="GitHub" color="neutral" variant="ghost" />
        </template>
</UHeader> -->

      <UMain>
        <NuxtPage />
      </UMain>

      <USeparator />

      <UContainer class="py-8">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <UCard>
            <template #header>
              <div class="flex items-center justify-between">
                <h2 class="text-base font-semibold">Looking for the legacy client?</h2>
              </div>
            </template>

            <p class="text-sm text-muted">
              The Logmad chat client has been deprecated since December 8th, 2026. You can still access it at
              <span class="text-black dark:text-white">legacy.chat.alimad.co</span>.
            </p>
            <UButton to="https://legacy.chat.alimad.co" target="_blank" label="Open" icon="i-lucide-arrow-up-right"
              color="primary" variant="soft" size="sm" class="mt-3" />
          </UCard>

          <UCard>
            <template #header>
              <div class="flex items-center justify-between">
                <h2 class="text-base font-semibold">Singal</h2>
              </div>
            </template>

            <p class="text-sm text-muted">
              Chatmad is currently under heavy development, but we have put out an AI-made demo
              where you can see how it would look like.
            </p>
            <UButton to="https://testing.chat.alimad.co/#alimad" target="_blank" label="Try it out"
              icon="i-lucide-arrow-up-right" color="primary" variant="soft" size="sm" class="mt-3" />
          </UCard>
        </div>
      </UContainer>

      <USeparator />

      <UFooter>
        <template #left>
          <div>
            <p class="text-sm text-muted">
              * End-to-end encryption is currently not supported on the main branch. We are still working on the full
              implementation. Until then, you can enjoy other features without the end-to-end encryption.
            </p>
            <h2 class="text-sm">
              Built with :3c and &lt;3 by alimad
            </h2>
          </div>
        </template>

        <template #right>
          <UButton to="https://github.com/Alimadcorp/chatmad" target="_blank" icon="i-simple-icons-github"
            aria-label="GitHub" color="neutral" variant="ghost" />
        </template>
      </UFooter>
    </div>
  </UApp>
</template>
