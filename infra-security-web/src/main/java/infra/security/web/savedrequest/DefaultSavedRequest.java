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

package infra.security.web.savedrequest;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

import infra.http.HttpCookie;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.ObjectUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.util.UriComponentsBuilder;

/**
 * Represents central information from a {@code ServerHttpExchange}.
 * <p>
 * This class is used by
 * {@link AbstractAuthenticationProcessingFilter}
 * and {@link SavedRequestAwareWrapper} to
 * reproduce the request after successful authentication. An instance of this class is
 * stored at the time of an authentication exception by
 * {@link ExceptionTranslationFilter}.
 * <p>
 * <em>IMPLEMENTATION NOTE</em>: It is assumed that this object is accessed only from the
 * context of a single thread, so no synchronization around internal collection classes is
 * performed.
 * <p>
 * This class is based on code in Apache Tomcat.
 *
 * @author Craig McClanahan
 * @author Andrey Grebnev
 * @author Ben Alex
 * @author Luke Taylor
 * @author Ngoc Nhan
 */
public class DefaultSavedRequest implements SavedRequest {

  @Serial
  private static final long serialVersionUID = 1L;

  protected static final Logger logger = LoggerFactory.getLogger(DefaultSavedRequest.class);

  private static final String HEADER_IF_NONE_MATCH = "If-None-Match";

  private static final String HEADER_IF_MODIFIED_SINCE = "If-Modified-Since";

  private final ArrayList<HttpCookie> cookies = new ArrayList<>();

  private final ArrayList<Locale> locales = new ArrayList<>();

  private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

  private final MultiValueMap<String, String> parameters = MultiValueMap.forLinkedHashMap();

  private final HttpMethod method;

  private final @Nullable String queryString;

  private final String requestURI;

  private final @Nullable String requestURL;

  private final String scheme;

  private final String serverName;

  private final int serverPort;

  private final @Nullable String matchingRequestParameterName;

  public DefaultSavedRequest(ServerHttpExchange request) {
    this(request, null);
  }

  public DefaultSavedRequest(ServerHttpExchange request, @Nullable String matchingRequestParameterName) {
    Assert.notNull(request, "Request required");
    // Cookies
    addCookies(request.getCookies());
    // Headers
    for (String name : request.getHeaderNames()) {
      // Skip If-Modified-Since and If-None-Match header. SEC-1412, SEC-1624.
      if (HEADER_IF_MODIFIED_SINCE.equalsIgnoreCase(name) || HEADER_IF_NONE_MATCH.equalsIgnoreCase(name)) {
        continue;
      }
      for (String value : request.getHeaders(name)) {
        addHeader(name, value);
      }
    }
    // Locales
    addLocale(request.getPreferredLocale());
    // Parameters
    addParameters(request.getParameters());
    // Primitives
    this.method = request.getMethod();
    this.queryString = request.getQueryString();
    this.requestURI = request.getRequestURI();
    this.serverPort = request.getServerPort();
    this.requestURL = request.getRequestURL();
    this.scheme = request.getScheme();
    this.serverName = request.getServerName();
    this.matchingRequestParameterName = matchingRequestParameterName;
  }

  /**
   * Private constructor invoked through Builder
   */
  private DefaultSavedRequest(Builder builder) {
    this.method = (builder.method != null) ? builder.method : HttpMethod.GET;
    this.queryString = builder.queryString;
    this.requestURI = Objects.requireNonNull(builder.requestURI);
    this.requestURL = builder.requestURL;
    this.scheme = Objects.requireNonNull(builder.scheme);
    this.serverName = Objects.requireNonNull(builder.serverName);
    this.serverPort = builder.serverPort;
    this.matchingRequestParameterName = builder.matchingRequestParameterName;
  }

  private void addCookies(HttpCookie[] cookies) {
    for (HttpCookie cookie : cookies) {
      addCookie(cookie);
    }
  }

  private void addCookie(HttpCookie cookie) {
    this.cookies.add(cookie);
  }

  private void addHeader(String name, String value) {
    List<String> values = this.headers.computeIfAbsent(name, (key) -> new ArrayList<>());
    values.add(value);
  }

  private void addLocale(Locale locale) {
    this.locales.add(locale);
  }

  private void addParameters(MultiValueMap<String, String> parameters) {
    this.parameters.setAll(parameters);
  }

  @Override
  public List<HttpCookie> getCookies() {
    return cookies;
  }

  /**
   * Indicates the URL that the user agent used for this request.
   *
   * @return the full URL of this request
   */
  @Override
  public String getRedirectUrl() {
    String queryString = createQueryString(this.queryString, this.matchingRequestParameterName);
    return UrlUtils.buildFullRequestUrl(this.scheme, this.serverName, this.serverPort, this.requestURI,
            queryString);
  }

  @Override
  public HttpHeaders getHeaders() {
    return HttpHeaders.copyOf(this.headers);
  }

  @Override
  public Collection<String> getHeaderNames() {
    return this.headers.keySet();
  }

  @Override
  public List<String> getHeaderValues(String name) {
    List<String> values = this.headers.get(name);
    return (values != null) ? values : Collections.emptyList();
  }

  @Override
  public List<Locale> getLocales() {
    return this.locales;
  }

  @Override
  public HttpMethod getMethod() {
    return method;
  }

  @Override
  public MultiValueMap<String, String> getParameterMap() {
    return this.parameters;
  }

  @Override
  public @Nullable List<String> getParameterValues(String name) {
    return this.parameters.get(name);
  }

  public @Nullable String getQueryString() {
    return (this.queryString);
  }

  public @Nullable String getRequestURI() {
    return (this.requestURI);
  }

  public @Nullable String getRequestURL() {
    return this.requestURL;
  }

  public @Nullable String getScheme() {
    return this.scheme;
  }

  public @Nullable String getServerName() {
    return this.serverName;
  }

  public int getServerPort() {
    return this.serverPort;
  }

  @Override
  public String toString() {
    return "DefaultSavedRequest [" + getRedirectUrl() + "]";
  }

  private static @Nullable String createQueryString(@Nullable String queryString,
          @Nullable String matchingRequestParameterName) {
    if (matchingRequestParameterName == null) {
      return queryString;
    }
    if (StringUtils.isEmpty(queryString)) {
      return matchingRequestParameterName;
    }
    return UriComponentsBuilder.create()
            .query(queryString)
            .replaceQueryParam(matchingRequestParameterName)
            .queryParam(matchingRequestParameterName)
            .build()
            .getQuery();
  }

  @JsonIgnoreProperties(ignoreUnknown = true)
  @tools.jackson.databind.annotation.JsonPOJOBuilder(withPrefix = "set")
  public static class Builder {

    private @Nullable List<HttpCookie> cookies = null;

    private @Nullable List<Locale> locales = null;

    private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    private MultiValueMap<String, String> parameters = MultiValueMap.forAdaptation(new TreeMap<>(String.CASE_INSENSITIVE_ORDER));

    private @Nullable HttpMethod method;

    private @Nullable String queryString;

    private @Nullable String requestURI;

    private @Nullable String requestURL;

    private @Nullable String scheme;

    private @Nullable String serverName;

    private int serverPort = 80;

    private @Nullable String matchingRequestParameterName;

    public Builder setCookies(List<HttpCookie> cookies) {
      this.cookies = cookies;
      return this;
    }

    public Builder setLocales(List<Locale> locales) {
      this.locales = locales;
      return this;
    }

    public Builder setHeaders(Map<String, List<String>> header) {
      this.headers.putAll(header);
      return this;
    }

    public Builder setParameters(MultiValueMap<String, String> parameters) {
      this.parameters = parameters;
      return this;
    }

    public Builder setMethod(HttpMethod method) {
      this.method = method;
      return this;
    }

    public Builder setQueryString(@Nullable String queryString) {
      this.queryString = queryString;
      return this;
    }

    public Builder setRequestURI(@Nullable String requestURI) {
      this.requestURI = requestURI;
      return this;
    }

    public Builder setRequestURL(String requestURL) {
      this.requestURL = requestURL;
      return this;
    }

    public Builder setScheme(@Nullable String scheme) {
      this.scheme = scheme;
      return this;
    }

    public Builder setServerName(@Nullable String serverName) {
      this.serverName = serverName;
      return this;
    }

    public Builder setServerPort(int serverPort) {
      this.serverPort = serverPort;
      return this;
    }

    public Builder setMatchingRequestParameterName(String matchingRequestParameterName) {
      this.matchingRequestParameterName = matchingRequestParameterName;
      return this;
    }

    public DefaultSavedRequest build() {
      DefaultSavedRequest savedRequest = new DefaultSavedRequest(this);
      if (ObjectUtils.isNotEmpty(this.cookies)) {
        for (HttpCookie cookie : this.cookies) {
          savedRequest.addCookie(cookie);
        }
      }
      if (ObjectUtils.isNotEmpty(this.locales)) {
        savedRequest.locales.addAll(this.locales);
      }
      savedRequest.addParameters(this.parameters);
      this.headers.remove(HEADER_IF_MODIFIED_SINCE);
      this.headers.remove(HEADER_IF_NONE_MATCH);
      for (Map.Entry<String, List<String>> entry : this.headers.entrySet()) {
        String headerName = entry.getKey();
        List<String> headerValues = entry.getValue();
        for (String headerValue : headerValues) {
          savedRequest.addHeader(headerName, headerValue);
        }
      }
      return savedRequest;
    }

  }

}
