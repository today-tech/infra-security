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

package infra.security.web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import infra.http.HttpMethod;
import infra.http.server.RequestPath;
import infra.http.uri.UriComponentsBuilder;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

public final class TestMockHttpRequests {

  private TestMockHttpRequests() {

  }

  public static Builder get() {
    return new Builder(HttpMethod.GET);
  }

  public static Builder get(String url) {
    return get().applyUrl(url);
  }

  public static Builder post() {
    return new Builder(HttpMethod.POST);
  }

  public static Builder post(String url) {
    return post().applyUrl(url);
  }

  public static Builder request(String method) {
    return new Builder(HttpMethod.valueOf(method));
  }

  public static final class Builder {

    private static final Pattern URL = Pattern.compile("((?<scheme>https?)://)?"
            + "((?<hostname>[^:/]+)(:(?<port>\\d+))?)?" + "(?<path>[^?]+)?" + "(\\?(?<query>.*))?");

    private final HttpMethod method;

    private String requestUri;

    private final Map<String, String> parameters = new LinkedHashMap<>();

    private String scheme = MockRequest.DEFAULT_SCHEME;

    private int port = MockRequest.DEFAULT_SERVER_PORT;

    private String hostname = MockRequest.DEFAULT_SERVER_NAME;

    private String queryString;

    private Builder(HttpMethod method) {
      this.method = method;
    }

    private Builder applyUrl(String url) {
      Matcher matcher = URL.matcher(url);
      if (matcher.matches()) {
        applyElement(this::scheme, matcher.group("scheme"));
        applyElement(this::port, matcher.group("port"));
        applyElement(this::serverName, matcher.group("hostname"));
        applyElement(this::requestUri, matcher.group("path"));
        applyElement(this::queryString, matcher.group("query"));
      }
      return this;
    }

    private <T> void applyElement(Consumer<T> apply, T value) {
      if (value != null) {
        apply.accept(value);
      }
    }

    public Builder requestUri(String requestUri) {
      this.requestUri = requestUri;
      return this;
    }

    public Builder param(String name, String value) {
      this.parameters.put(name, value);
      return this;
    }

    private Builder port(String port) {
      if (port != null) {
        this.port = Integer.parseInt(port);
      }
      return this;
    }

    public Builder port(int port) {
      this.port = port;
      return this;
    }

    public Builder queryString(String queryString) {
      this.queryString = queryString;
      return this;
    }

    public Builder scheme(String scheme) {
      this.scheme = scheme;
      return this;
    }

    public Builder serverName(String serverName) {
      this.hostname = serverName;
      return this;
    }

    public MockServerHttpExchange buildContext() {
      return new MockServerHttpExchange(build());
    }

    /**
     * Build an exchange whose full request URI already includes the supplied context path.
     */
    public MockServerHttpExchange buildContext(String contextPath) {
      return new MockServerHttpExchange(build()) {
        @Override
        protected RequestPath readRequestPath() {
          return RequestPath.parse(getRequestURI(), contextPath);
        }
      };
    }

    public MockRequest build() {
      MockRequest request = new MockRequest();
      Map<String, List<String>> params = UriComponentsBuilder.forURIString("?" + this.queryString)
              .build()
              .getQueryParams();
      for (Map.Entry<String, List<String>> entry : params.entrySet()) {
        for (String value : entry.getValue()) {
          request.addParameter(entry.getKey(), value);
        }
      }
      applyElement(request::setMethod, this.method.name());
      applyElement(request::setParameters, this.parameters);
      applyElement(request::setScheme, this.scheme);
      applyElement(request::setServerPort, this.port);
      applyElement(request::setServerName, this.hostname);
      applyElement(request::setQueryString, this.queryString);
      applyElement(request::setRequestURI, this.requestUri);
      request.setSecure("https".equals(this.scheme));
      return request;
    }

  }

}
