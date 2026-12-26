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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.MediaType;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.util.CollectionUtils;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.DelegatingServerHttpExchange;
import infra.web.ServerHttpExchange;

/**
 * Provides request parameters, headers and cookies from either an original request or a
 * saved request.
 *
 * <p>
 * Note that not all request parameters in the original request are emulated by this
 * wrapper. Nevertheless, the important data from the original request is emulated and
 * this should prove adequate for most purposes (in particular standard HTTP GET and POST
 * operations).
 *
 * <p>
 * Added into a request by
 * {@link RequestCacheAwareFilter}.
 *
 * @author Andrey Grebnev
 * @author Ben Alex
 * @author Luke Taylor
 */
class SavedRequestAwareWrapper extends DelegatingServerHttpExchange {

  protected static final Logger logger = LoggerFactory.getLogger(SavedRequestAwareWrapper.class);

  protected SavedRequest savedRequest;

  SavedRequestAwareWrapper(SavedRequest saved, ServerHttpExchange request) {
    super(request);
    this.savedRequest = saved;
  }

  @Override
  public HttpHeaders requestHeaders() {
    return savedRequest.getHeaders();
  }

  @Override
  public HttpHeaders getHeaders() {
    return savedRequest.getHeaders();
  }

  @Override
  public @Nullable String getHeader(String name) {
    List<String> values = this.savedRequest.getHeaderValues(name);
    return CollectionUtils.firstElement(values);
  }

  @Override
  public Collection<String> getHeaderNames() {
    return savedRequest.getHeaderNames();
  }

  @Override
  public List<String> getHeaders(String name) {
    return savedRequest.getHeaderValues(name);
  }

  @Override
  public @Nullable Locale getPreferredLocale() {
    List<Locale> locales = this.savedRequest.getLocales();
    return locales.isEmpty() ? Locale.getDefault() : locales.get(0);
  }

  @Override
  public HttpMethod getMethod() {
    return this.savedRequest.getMethod();
  }

  @Override
  public @Nullable String getContentTypeAsString() {
    return getHeader(HttpHeaders.CONTENT_TYPE);
  }

  @Override
  public @Nullable MediaType getContentType() {
    return getHeaders().getContentType();
  }

  @Override
  public MultiValueMap<String, String> getParameters() {
    Set<String> names = getCombinedParameterNames();
    var parameterMap = MultiValueMap.<String, String>forLinkedHashMap(names.size());
    for (String name : names) {
      parameterMap.addAll(name, getParameterValues(name));
    }
    return parameterMap;
  }

  /**
   * If the parameter is available from the wrapped request then the request has been
   * forwarded/included to a URL with parameters, either supplementing or overriding the
   * saved request values.
   * <p>
   * In this case, the value from the wrapped request should be used.
   * <p>
   * If the value from the wrapped request is null, an attempt will be made to retrieve
   * the parameter from the saved request.
   */
  @Override
  public @Nullable String getParameter(String name) {
    String value = super.getParameter(name);
    if (value != null) {
      return value;
    }
    var values = this.savedRequest.getParameterValues(name);
    if (values == null || values.isEmpty()) {
      return null;
    }
    return values.get(0);
  }

  @Override
  public Set<String> getParameterNames() {
    return getCombinedParameterNames();
  }

  private Set<String> getCombinedParameterNames() {
    Set<String> names = new HashSet<>();
    names.addAll(super.getParameterNames());
    names.addAll(this.savedRequest.getParameterMap().keySet());
    return names;
  }

  @Override
  public String @Nullable [] getParameterValues(String name) {
    var savedRequestParams = this.savedRequest.getParameterValues(name);
    String[] wrappedRequestParams = super.getParameterValues(name);
    if (savedRequestParams == null) {
      return wrappedRequestParams;
    }
    if (wrappedRequestParams == null) {
      return StringUtils.toStringArray(savedRequestParams);
    }
    // We have parameters in both saved and wrapped requests so have to merge them
    List<String> wrappedParamsList = Arrays.asList(wrappedRequestParams);
    List<String> combinedParams = new ArrayList<>(wrappedParamsList);
    // We want to add all parameters of the saved request *apart from* duplicates of
    // those already added
    for (String savedRequestParam : savedRequestParams) {
      if (!wrappedParamsList.contains(savedRequestParam)) {
        combinedParams.add(savedRequestParam);
      }
    }
    return StringUtils.toStringArray(combinedParams);
  }

}
