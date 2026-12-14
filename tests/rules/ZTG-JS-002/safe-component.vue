<template>
  <article>
    <h2>{{ post.title }}</h2>
    <div v-html="DOMPurify.sanitize(post.body)"></div>
    <p v-text="post.summary"></p>
  </article>
</template>

<script setup>
import DOMPurify from 'dompurify';
defineProps(['post']);
</script>
