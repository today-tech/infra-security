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

package infra.security.config.annotation.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpHeaders;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.web.SecurityFilterChain;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.Filter;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.config.annotation.ResourceHandlerRegistry;
import infra.web.config.annotation.WebMvcConfigurer;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class HttpSecurityHeadersTests {

  @Autowired
  ApplicationContext wac;

  @Autowired
  Filter infraSecurityFilterChain;

  MockMvc mockMvc;

  @BeforeEach
  public void setup() {
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).addFilters(this.infraSecurityFilterChain).build();
  }

  // gh-2953
  // gh-3975
  @Test
  public void headerWhenSpringMvcResourceThenCacheRelatedHeadersReset() throws Exception {
    // @formatter:off
		this.mockMvc.perform(get("/resources/file.js"))
				.andExpect(status().isOk())
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "max-age=12345"))
				.andExpect(header().doesNotExist(HttpHeaders.PRAGMA))
				.andExpect(header().doesNotExist(HttpHeaders.EXPIRES));
		// @formatter:on
  }

  @Test
  public void headerWhenNotSpringResourceThenCacheRelatedHeadersSet() throws Exception {
    // @formatter:off
		this.mockMvc.perform(get("/notresource"))
				.andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate"))
				.andExpect(header().string(HttpHeaders.PRAGMA, "no-cache"))
				.andExpect(header().string(HttpHeaders.EXPIRES, "0"));
		// @formatter:on
  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

  @EnableWebMvc
  @Configuration
  static class WebMvcConfig implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
      // @formatter:off
			registry.addResourceHandler("/resources/**")
					.addResourceLocations("classpath:/resources/")
					.setCachePeriod(12345);
			// @formatter:on
    }

  }

}
