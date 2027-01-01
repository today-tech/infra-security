/*
 * Copyright 2002-2024 the original author or authors.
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

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import infra.http.HttpHeaders;
import infra.test.app.context.InfraTest;
import infra.test.web.server.LocalServerPort;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 */
@InfraTest(webEnvironment = InfraTest.WebEnvironment.RANDOM_PORT)
class HelloSecurityApplicationTests {

  @LocalServerPort
  int port;

  @Test
  void anonymousApiRequestReceivesBasicChallenge() throws Exception {
    var response = get("application/json", null);
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow()).startsWith("Basic ");
  }

  @Test
  void anonymousBrowserRequestRedirectsToLogin() throws Exception {
    var response = get("text/html", null);
    assertThat(response.statusCode()).isEqualTo(302);
    assertThat(response.headers().firstValue("Location").orElseThrow()).endsWith("/login");
  }

  @Test
  void formLoginAndLogoutChangeAccessToHome() throws Exception {
    var browser = new Browser(port);
    assertThat(browser.login()).endsWith("/");
    assertThat(browser.get("/").body()).isEqualTo("Hello, INFRA Security!");
    assertThat(browser.logout()).endsWith("/login?logout");
    assertThat(browser.get("/").statusCode()).isEqualTo(302);
  }

  @Test
  void onlyValidCredentialsGrantAccess() throws Exception {
    assertThat(get("text/plain", "wrong").statusCode()).isEqualTo(401);
    var response = get("text/plain", "password");
    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.body()).isEqualTo("Hello, INFRA Security!");
  }

  private HttpResponse<String> get(String accept, @Nullable String password) throws Exception {
    var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/"))
            .timeout(Duration.ofSeconds(10)).header("Accept", accept);
    if (password != null) {
      request.header("Authorization", "Basic " + HttpHeaders.encodeBasicAuth("user", password, null));
    }
    return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

}
