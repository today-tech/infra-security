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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.web.PortMapper;
import infra.security.web.SecurityFilterChain;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.test.web.mock.MockMvc;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link HttpsRedirectConfigurerTests}
 *
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class HttpsRedirectConfigurerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void getWhenSecureThenDoesNotRedirect() throws Exception {
    this.spring.register(RedirectToHttpConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("https://localhost"))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  @Test
  public void getWhenInsecureThenRespondsWithRedirectToSecure() throws Exception {
    this.spring.register(RedirectToHttpConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("http://localhost"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("https://localhost"));
		// @formatter:on
  }

  @Test
  public void getWhenInsecureAndPathRequiresTransportSecurityThenRedirects() throws Exception {
    this.spring.register(SometimesRedirectToHttpsConfig.class, UsePathPatternConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("http://localhost:8080"))
				.andExpect(status().isNotFound());
		this.mvc.perform(get("http://localhost:8080/secure"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("https://localhost:8443/secure"));
		// @formatter:on
  }

  @Test
  public void getWhenInsecureAndUsingCustomPortMapperThenRespondsWithRedirectToSecurePort() throws Exception {
    this.spring.register(RedirectToHttpsViaCustomPortsConfig.class).autowire();
    PortMapper portMapper = this.spring.getContext().getBean(PortMapper.class);
    given(portMapper.lookupHttpsPort(4080)).willReturn(4443);
    // @formatter:off
		this.mvc.perform(get("http://localhost:4080"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("https://localhost:4443"));
		// @formatter:on
  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class RedirectToHttpConfig {

    @Bean
    SecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.redirectToHttps(withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class SometimesRedirectToHttpsConfig {

    @Bean
    SecurityFilterChain infraSecurity(HttpSecurity http, PathPatternRequestMatcher.Builder path) throws Exception {
      // @formatter:off
			http
				.redirectToHttps((https) -> https.requestMatchers(path.matcher("/secure")));
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class RedirectToHttpsViaCustomPortsConfig {

    @Bean
    SecurityFilterChain infraSecurity(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.portMapper((p) -> p.portMapper(portMapper()))
				.redirectToHttps(withDefaults());

			// @formatter:on
      return http.build();
    }

    @Bean
    PortMapper portMapper() {
      return mock(PortMapper.class);
    }

  }

  @Configuration
  static class UsePathPatternConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      return new PathPatternRequestMatcherBuilderFactoryBean();
    }

  }

}
