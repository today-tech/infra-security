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

import java.util.Collections;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.PortMapperImpl;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;

import static infra.security.config.Customizer.withDefaults;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class PortMapperConfigurerTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test
  public void requestWhenPortMapperTwiceInvokedThenDoesNotOverride() throws Exception {
    this.spring.register(InvokeTwiceDoesNotOverride.class).autowire();
    this.mockMvc.perform(get("http://localhost:543")).andExpect(redirectedUrl("https://localhost:123"));
  }

  @Test
  public void requestWhenPortMapperHttpMapsToInLambdaThenRedirectsToHttpsPort() throws Exception {
    this.spring.register(HttpMapsToInLambdaConfig.class).autowire();
    this.mockMvc.perform(get("http://localhost:543")).andExpect(redirectedUrl("https://localhost:123"));
  }

  @Test
  public void requestWhenCustomPortMapperInLambdaThenRedirectsToHttpsPort() throws Exception {
    this.spring.register(CustomPortMapperInLambdaConfig.class).autowire();
    this.mockMvc.perform(get("http://localhost:543")).andExpect(redirectedUrl("https://localhost:123"));
  }

  @Configuration
  @EnableWebSecurity
  static class InvokeTwiceDoesNotOverride {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.redirectToHttps(configurer -> {

              })
              .portMapper((mapper) -> mapper
                      .http(543).mapsTo(123))
              .portMapper(withDefaults());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class HttpMapsToInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.redirectToHttps((requiresChannel) -> {

              })
              .portMapper((portMapper) -> portMapper
                      .http(543).mapsTo(123)
              );
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomPortMapperInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      PortMapperImpl customPortMapper = new PortMapperImpl();
      customPortMapper.setPortMappings(Collections.singletonMap("543", "123"));
      http.redirectToHttps((configurer) -> {
              })
              .portMapper((portMapper) -> portMapper
                      .portMapper(customPortMapper)
              );
      return http.build();
    }

  }

}
