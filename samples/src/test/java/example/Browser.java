/*
 * Copyright 2026 - 2027 the TODAY authors.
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

package example;

import java.net.CookieManager;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/** A separate cookie jar per browser; submit the CSRF token from each generated form. */
final class Browser {

  private static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

  private final HttpClient client = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

  private final URI baseUrl;

  Browser(int port) {
    this.baseUrl = URI.create("http://127.0.0.1:" + port);
  }

  HttpResponse<String> get(String path) throws Exception {
    return client.send(request(path).build(), HttpResponse.BodyHandlers.ofString());
  }

  String login() throws Exception {
    return submit("/login", "username=user&password=password&");
  }

  String logout() throws Exception {
    return submit("/logout", "");
  }

  private String submit(String path, String fields) throws Exception {
    var page = get(path);
    assertThat(page.statusCode()).isEqualTo(200);
    var token = CSRF.matcher(page.body());
    assertThat(token.find()).as("CSRF token on %s", path).isTrue();
    String body = fields + "_csrf=" + URLEncoder.encode(token.group(1), StandardCharsets.UTF_8);
    var post = request(path).header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build();
    var response = client.send(post, HttpResponse.BodyHandlers.ofString());
    assertThat(response.statusCode()).as("POST %s", path).isEqualTo(302);
    return response.headers().firstValue("Location").orElseThrow();
  }

  private HttpRequest.Builder request(String path) {
    return HttpRequest.newBuilder(baseUrl.resolve(path)).timeout(Duration.ofSeconds(10))
            .header("Accept", "text/html");
  }

}
