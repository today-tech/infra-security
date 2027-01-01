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

package infra.security.web.authentication.ui;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Daniel Garnier-Moiroux
 */
public class DefaultResourcesFilterTests {

  @Nested
  class CssFilter {

    private final DefaultResourcesFilter cssFilter = DefaultResourcesFilter.css();

    private final MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new Object())
            .addFilters(this.cssFilter)
            .build();

    @Test
    void doFilterThenRender() throws Exception {
      this.mockMvc.perform(get("/default-ui.css"))
              .andExpect(status().isOk())
              .andExpect(content().contentType("text/css;charset=UTF-8"))
              .andExpect(result -> assertThat(result.getResponse().getContentAsString()).contains("body {"));
    }

    @Test
    void doFilterWhenPathDoesNotMatchThenCallsThrough() throws Exception {
      this.mockMvc.perform(get("/does-not-match")).andExpect(status().isNotFound());
    }

    @Test
    void toStringPrintsPathAndResource() {
      assertThat(this.cssFilter.toString()).isEqualTo(
              "DefaultResourcesFilter [matcher=PathPattern [GET /default-ui.css], resource=infra/security/default-ui.css]");
    }

  }

  @Nested
  class WebAuthnFilter {

    private final DefaultResourcesFilter webauthnFilter = DefaultResourcesFilter.webauthn();

    private final MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new Object())
            .addFilters(this.webauthnFilter)
            .build();

    @Test
    void doFilterThenRender() throws Exception {
      this.mockMvc.perform(get("/login/webauthn.js"))
              .andExpect(status().isOk())
              .andExpect(content().contentType("text/javascript;charset=UTF-8"))
              .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                      .contains("async function authenticate("));
    }

    @Test
    void doFilterWhenPathDoesNotMatchThenCallsThrough() throws Exception {
      this.mockMvc.perform(get("/does-not-match")).andExpect(status().isNotFound());
    }

    @Test
    void toStringPrintsPathAndResource() {
      assertThat(this.webauthnFilter.toString()).isEqualTo(
              "DefaultResourcesFilter [matcher=PathPattern [GET /login/webauthn.js], resource=infra/security/infra-security-webauthn.js]");
    }

  }

}
