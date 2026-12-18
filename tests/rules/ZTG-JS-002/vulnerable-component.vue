<template>
  <article>
    <h2>{{ post.title }}</h2>
    <div v-html="post.body"></div>
  </article>
</template>

<script setup>
defineProps(['post']);
</script>
