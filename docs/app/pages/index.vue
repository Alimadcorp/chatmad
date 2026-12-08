<template>
  <div>
    <UPageHero
      title="Chatmad"
      description="An end-to-end encrypted*, post-quantum post-compromise secure*, cross-platform, lighweight, flexible and easy-to-use communication platform."
      :links="[{
        label: 'Try it out',
        to: '/app',
        trailingIcon: 'i-lucide-arrow-right',
        size: 'xl',
        disabled: true
      }, {
        label: 'View on GitHub',
        to: 'https://github.com/Alimadcorp/chatmad',
        target: '_blank',
        icon: 'i-simple-icons-github',
        size: 'xl',
        color: 'neutral',
        variant: 'subtle'
      }]"
    />

    <UPageSection
      id="features"
      title="Everything you need, in one app"
      description="Encrypt*, don't encrypt. Make it dark, make it light. Unlike modern platforms, you'll always have a clear choice to customize the app to your heart's content."
      :features="[{
        icon: 'i-lucide-rocket',
        title: 'Easy to setup and use',
        description: 'Small setup file, intuitive user interface, clear questions and choices, pre-made setup templates to onboard even faster!'
      }, {
        icon: 'i-lucide-palette',
        title: 'Beautiful by default',
        description: 'Design system with customizability, consistent spacing, and polished components that look great out of the box.'
      }, {
        icon: 'i-lucide-zap',
        title: 'Lightning fast',
        description: 'Optimized for performance with Rust backend and desktop app, Flutter on iOS and Android, and minified HTML web app.'
      }, {
        icon: 'i-lucide-blocks',
        title: 'More than one needs, but enough for many',
        description: 'There\'s a lot of features packed inside out of which you can choose the ones you want!'
      }, {
        icon: 'i-lucide-code-2',
        title: 'Post quantum end-to-end encryption*',
        description: 'Secured with a modified version of The Signal protocol, uses ML-KEM to provide post-quantum encryption out of the box.'
      }, {
        icon: 'i-lucide-shield-check',
        title: 'Self hostable & open source',
        description: 'Run your own server, make contributions to the main repo or make your own fork!'
      }]"
    />

    <UPageSection>
      <UPageCTA
        title="Too tired of modern-day chatting apps?"
        description="Join us in redifining how communication is done."
        variant="subtle"
        :links="[{
          label: 'Get started',
          to: '/app',
          trailingIcon: 'i-lucide-arrow-right',
          color: 'neutral',
          disabled: true
        }, {
          label: 'View on GitHub',
          to: 'https://github.com/Alimadcorp/chatmad',
          target: '_blank',
          icon: 'i-simple-icons-github',
          color: 'neutral',
          variant: 'outline'
        }]"
      />
    </UPageSection>
  </div>
</template>
