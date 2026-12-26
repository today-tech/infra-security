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

package infra.security.config.http;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.Arrays;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.web.annotation.CrossOrigin;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.cors.CorsConfiguration;
import infra.web.cors.UrlBasedCorsConfigurationSource;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.options;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 * @author Tim Ysewyn
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class HttpCorsConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/HttpCorsConfigTests";

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void autowireWhenMissingMvcThenGivesInformativeError() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.configLocations(this.xml("RequiresMvc")).autowire())
            .havingRootCause()
            .withMessageContaining(
                    "Please ensure INFRA Security & Web MVC are configured in a shared ApplicationContext");
  }

  @Test
  public void getWhenUsingCorsThenDoesInfraSecurityCorsHandshake() throws Exception {
    this.spring.configLocations(this.xml("WithCors")).autowire();
    // @formatter:off
		this.mvc.perform(get("/").with(this.approved()))
				.andExpect(corsResponseHeaders())
				.andExpect((status().isIAmATeapot()));
		this.mvc.perform(options("/").with(this.preflight()))
				.andExpect(corsResponseHeaders())
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void getWhenUsingCustomCorsConfigurationSourceThenDoesInfraSecurityCorsHandshake() throws Exception {
    this.spring.configLocations(this.xml("WithCorsConfigurationSource")).autowire();
    // @formatter:off
		this.mvc.perform(get("/").with(this.approved()))
				.andExpect(corsResponseHeaders())
				.andExpect((status().isIAmATeapot()));
		this.mvc.perform(options("/").with(this.preflight()))
				.andExpect(corsResponseHeaders())
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void getWhenUsingCustomCorsFilterThenDoesSPringSecurityCorsHandshake() throws Exception {
    this.spring.configLocations(this.xml("WithCorsFilter")).autowire();
    // @formatter:off
		this.mvc.perform(get("/").with(this.approved()))
				.andExpect(corsResponseHeaders())
				.andExpect((status().isIAmATeapot()));
		this.mvc.perform(options("/").with(this.preflight()))
				.andExpect(corsResponseHeaders())
				.andExpect(status().isOk());
		// @formatter:on
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  private MockRequestCustomizer preflight() {
    return cors(true);
  }

  private MockRequestCustomizer approved() {
    return cors(false);
  }

  private MockRequestCustomizer cors(boolean preflight) {
    return (request, context) -> {
      request.addHeader(HttpHeaders.ORIGIN, "https://example.com");
      if (preflight) {
        request.setMethod(HttpMethod.OPTIONS.name());
        request.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, HttpMethod.POST.name());
      }
    };
  }

  private ResultMatcher corsResponseHeaders() {
    return (result) -> {
      header().exists("Access-Control-Allow-Origin").match(result);
      header().exists("X-Content-Type-Options").match(result);
    };
  }

  @RestController
  @CrossOrigin(methods = { HttpMethod.GET, HttpMethod.POST })
  static class CorsController {

    @RequestMapping("/")
    String hello() {
      return "Hello";
    }

  }

  static class MyCorsConfigurationSource extends UrlBasedCorsConfigurationSource {

    MyCorsConfigurationSource() {
      CorsConfiguration configuration = new CorsConfiguration();
      configuration.setAllowedOrigins(Arrays.asList("*"));
      configuration.setAllowedMethods(Arrays.asList(HttpMethod.GET.name(), HttpMethod.POST.name()));
      super.registerCorsConfiguration("/**", configuration);
    }

  }

}
