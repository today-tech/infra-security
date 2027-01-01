/*
 * Copyright 2023 the original author or authors.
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

package example;

import org.junit.jupiter.api.Test;

import infra.test.app.context.InfraTest;
import infra.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

@InfraTest(webEnvironment = InfraTest.WebEnvironment.RANDOM_PORT)
class MaximumSessionsTests {

  @LocalServerPort
  int port;

  @Test
  void secondLoginExpiresFirstSession() throws Exception {
    var first = new Browser(port);
    var second = new Browser(port);
    assertThat(first.login()).endsWith("/");
    assertThat(first.get("/").body()).isEqualTo("Hello, INFRA Security!");

    assertThat(second.login()).endsWith("/");
    var expired = first.get("/");
    assertThat(expired.statusCode()).isEqualTo(302);
    assertThat(expired.headers().firstValue("Location").orElseThrow()).endsWith("/login?expired");
    assertThat(second.get("/").body()).isEqualTo("Hello, INFRA Security!");
  }

}
