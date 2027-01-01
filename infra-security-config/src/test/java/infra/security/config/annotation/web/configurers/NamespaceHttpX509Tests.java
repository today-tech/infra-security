/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.annotation.web.configurers;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.io.InputStream;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

import javax.security.auth.x500.X500Principal;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.io.ClassPathResource;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.preauth.PreAuthenticatedGrantedAuthoritiesWebAuthenticationDetails;
import infra.test.web.mock.MockMvc;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.x509;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpX509Tests {

  private static final User USER = new User("customuser", "password",
          AuthorityUtils.createAuthorityList("ROLE_USER"));

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  void x509IgnoresCertificateHeadersAndMalformedExchangeAttributes() throws Exception {
    this.infra.register(X509Config.class, X509Controller.class).autowire();
    this.mvc.perform(get("/whoami").header("web.request.X509Certificate", "CN=rod")
            .header("X-Forwarded-Client-Cert", "Subject=\"CN=rod\""))
            .andExpect(status().isForbidden());
    this.mvc.perform(get("/whoami").requestAttr("web.request.X509Certificate", "CN=rod"))
            .andExpect(status().isForbidden());
  }

  @Test
  public void x509AuthenticationWhenUsingX509DefaultConfigurationThenMatchesNamespace() throws Exception {
    this.infra.register(X509Config.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rod.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("rod"));
  }

  @Test
  public void x509AuthenticationWhenHasCustomAuthenticationDetailsSourceThenMatchesNamespace() throws Exception {
    this.infra.register(AuthenticationDetailsSourceRefConfig.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rod.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("rod"));
    verifyBean(AuthenticationDetailsSource.class).buildDetails(any());
  }

  @Test
  public void x509AuthenticationWhenHasSubjectPrincipalRegexThenMatchesNamespace() throws Exception {
    this.infra.register(SubjectPrincipalRegexConfig.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rodatexampledotcom.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("rod"));
  }

  @Test
  public void x509AuthenticationWhenHasCustomPrincipalExtractorThenMatchesNamespace() throws Exception {
    this.infra.register(CustomPrincipalExtractorConfig.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rodatexampledotcom.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("rod@example.com"));
  }

  @Test
  public void x509AuthenticationWhenHasCustomUserDetailsServiceThenMatchesNamespace() throws Exception {
    this.infra.register(UserDetailsServiceRefConfig.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rodatexampledotcom.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("customuser"));
  }

  @Test
  public void x509AuthenticationWhenHasCustomAuthenticationUserDetailsServiceThenMatchesNamespace() throws Exception {
    this.infra.register(AuthenticationUserDetailsServiceConfig.class, X509Controller.class).autowire();
    X509Certificate certificate = loadCert("rodatexampledotcom.cer");
    this.mvc.perform(get("/whoami").with(x509(certificate))).andExpect(content().string("customuser"));
  }

  <T extends Certificate> T loadCert(String location) {
    try (InputStream is = new ClassPathResource(location).getInputStream()) {
      CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
      return (T) certFactory.generateCertificate(is);
    }
    catch (Exception ex) {
      throw new IllegalArgumentException(ex);
    }
  }

  <T> T verifyBean(Class<T> beanClass) {
    return verify(this.infra.getContext().getBean(beanClass));
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  public static class X509Config {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509(withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class AuthenticationDetailsSourceRefConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509((x509) -> x509
					.authenticationDetailsSource(authenticationDetailsSource()));
			// @formatter:on
      return http.build();
    }

    @Bean
    AuthenticationDetailsSource<ServerHttpExchange, PreAuthenticatedGrantedAuthoritiesWebAuthenticationDetails> authenticationDetailsSource() {
      return mock(AuthenticationDetailsSource.class);
    }

  }

  @EnableWebMvc
  @Configuration
  @EnableWebSecurity
  public static class SubjectPrincipalRegexConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509((x509) -> x509
					.subjectPrincipalRegex("CN=(.*?)@example.com(?:,|$)"));
			// @formatter:on
      return http.build();
    }

  }

  @EnableWebMvc
  @Configuration
  @EnableWebSecurity
  public static class CustomPrincipalExtractorConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod@example.com")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509((x509) -> x509
					.x509PrincipalExtractor(this::extractCommonName));
			// @formatter:on
      return http.build();
    }

    private String extractCommonName(X509Certificate certificate) {
      X500Principal principal = certificate.getSubjectX500Principal();
      return new X500Name(principal.getName()).getRDNs(BCStyle.CN)[0].getFirst().getValue().toString();
    }

  }

  @EnableWebMvc
  @Configuration
  @EnableWebSecurity
  public static class UserDetailsServiceRefConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509((x509) -> x509
					.userDetailsService((username) -> USER));
			// @formatter:on
      return http.build();
    }

  }

  @EnableWebMvc
  @Configuration
  @EnableWebSecurity
  public static class AuthenticationUserDetailsServiceConfig {

    @Bean
    UserDetailsService userDetailsService() {
      UserDetails user = User.withDefaultPasswordEncoder()
              .username("rod")
              .password("password")
              .roles("USER", "ADMIN")
              .build();
      return new InMemoryUserDetailsManager(user);
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.x509((x509) -> x509
					.authenticationUserDetailsService((authentication) -> USER));
			// @formatter:on
      return http.build();
    }

  }

  @RestController
  public static class X509Controller {

    @GetMapping("/whoami")
    public String whoami(@AuthenticationPrincipal(expression = "username") String name) {
      return name;
    }

  }

}
