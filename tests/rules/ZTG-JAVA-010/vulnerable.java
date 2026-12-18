@Configuration
class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()).formLogin(Customizer.withDefaults());
        return http.build();
    }
}
