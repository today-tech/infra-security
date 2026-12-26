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

import java.util.Collection;
import java.util.List;
import java.util.Locale;

import infra.http.HttpCookie;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.util.MultiValueMap;

/**
 * Encapsulates the functionality required of a cached request for both an authentication
 * mechanism (typically form-based login) to redirect to the original URL and for a
 * <tt>RequestCache</tt> to build a wrapped request, reproducing the original request
 * data.
 *
 * @author Luke Taylor
 */
public interface SavedRequest extends java.io.Serializable {

  /**
   * @return the URL for the saved request, allowing a redirect to be performed.
   */
  String getRedirectUrl();

  List<HttpCookie> getCookies();

  HttpMethod getMethod();

  List<Locale> getLocales();

  @Nullable
  List<String> getParameterValues(String name);

  MultiValueMap<String, String> getParameterMap();

  List<String> getHeaderValues(String name);

  Collection<String> getHeaderNames();

  HttpHeaders getHeaders();
}
