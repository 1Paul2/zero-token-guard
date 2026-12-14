<template>
  <p>{{ result }}</p>
</template>

<script setup lang="ts">
const props = defineProps<{ a: number; b: number }>();
const result = props.a + props.b;
</script>

<script type="application/json" id="defaults">
{ "eval": "eval(props.formula)" }
</script>
