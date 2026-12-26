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

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import infra.http.HttpCookie;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.util.Assert;
import infra.util.MultiValueMap;

/**
 * A Bean implementation of SavedRequest
 *
 * @author Rob Winch
 */
public class SimpleSavedRequest implements SavedRequest {

  @Serial
  private static final long serialVersionUID = 807650604272166969L;

  private String redirectUrl;

  private List<HttpCookie> cookies = new ArrayList<>();

  private HttpMethod method = HttpMethod.GET;

  private Map<String, List<String>> headers = new HashMap<>();

  private List<Locale> locales = new ArrayList<>();

  private MultiValueMap<String, String> parameters = MultiValueMap.forLinkedHashMap();

  public SimpleSavedRequest() {
    this.redirectUrl = "/";
  }

  public SimpleSavedRequest(String redirectUrl) {
    this.redirectUrl = redirectUrl;
  }

  public SimpleSavedRequest(SavedRequest request) {
    this.redirectUrl = request.getRedirectUrl();
    this.cookies = request.getCookies();
    for (String headerName : request.getHeaderNames()) {
      this.headers.put(headerName, request.getHeaderValues(headerName));
    }
    this.locales = request.getLocales();
    this.parameters = request.getParameterMap();
    this.method = request.getMethod();
  }

  @Override
  public String getRedirectUrl() {
    return this.redirectUrl;
  }

  @Override
  public List<HttpCookie> getCookies() {
    return this.cookies;
  }

  @Override
  public HttpMethod getMethod() {
    return this.method;
  }

  @Override
  public List<String> getHeaderValues(String name) {
    return this.headers.getOrDefault(name, new ArrayList<>());
  }

  @Override
  public Collection<String> getHeaderNames() {
    return this.headers.keySet();
  }

  @Override
  public HttpHeaders getHeaders() {
    return HttpHeaders.copyOf(this.headers);
  }

  @Override
  public List<Locale> getLocales() {
    return this.locales;
  }

  @Override
  public @Nullable List<String> getParameterValues(String name) {
    return this.parameters.getOrDefault(name, Collections.emptyList());
  }

  @Override
  public MultiValueMap<String, String> getParameterMap() {
    return this.parameters;
  }

  public void setRedirectUrl(String redirectUrl) {
    Assert.notNull(redirectUrl, "redirectUrl is required");
    this.redirectUrl = redirectUrl;
  }

  public void setCookies(List<HttpCookie> cookies) {
    Assert.notNull(cookies, "cookies is required");
    this.cookies = cookies;
  }

  public void setMethod(HttpMethod method) {
    Assert.notNull(method, "method is required");
    this.method = method;
  }

  public void setHeaders(Map<String, List<String>> headers) {
    Assert.notNull(headers, "headers is required");
    this.headers = headers;
  }

  public void setLocales(List<Locale> locales) {
    Assert.notNull(locales, "locales is required");
    this.locales = locales;
  }

  public void setParameters(MultiValueMap<String, String> parameters) {
    Assert.notNull(parameters, "parameters is required");
    this.parameters = parameters;
  }

}
