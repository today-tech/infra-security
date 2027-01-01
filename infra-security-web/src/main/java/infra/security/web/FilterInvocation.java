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

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketAddress;

import infra.http.HttpCookie;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.http.server.RequestPath;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.MultiValueMap;
import infra.util.StringUtils;
import infra.web.AbstractServerHttpExchange;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.async.WebAsyncRequest;
import infra.web.multipart.MultipartRequest;

/**
 * Holds objects associated with an HTTP filter.
 * <P>
 * Guarantees the request and response are instances of <code>ServerHttpExchange</code>
 * and that there are no <code>null</code> objects.
 * <p>
 * Required so that security system classes can obtain access to the filter environment,
 * as well as the request and response.
 *
 * @author Ben Alex
 * @author colin sampaleanu
 * @author Luke Taylor
 * @author Rob Winch
 */
public class FilterInvocation {

  static final FilterChain DUMMY_CHAIN = (req) -> {
    throw new UnsupportedOperationException("Dummy filter chain");
  };

  private final FilterChain chain;

  private final ServerHttpExchange request;

  public FilterInvocation(ServerHttpExchange request, FilterChain chain) {
    Assert.isTrue(request != null && chain != null, "Cannot pass null values to constructor");
    this.request = request;
    this.chain = chain;
  }

  public FilterInvocation(String path, @Nullable HttpMethod method) {
    this(path, null, method);
  }

  public FilterInvocation(String path, @Nullable String query, @Nullable HttpMethod method) {
    this(null, path, query, method);
  }

  /**
   * Create an invocation for a path within the given application. The path must
   * exclude the context path, which is included in the resulting request URI.
   */
  public FilterInvocation(@Nullable String contextPath, String path, @Nullable String query, @Nullable HttpMethod method) {
    DummyRequest request = new DummyRequest();
    if (StringUtils.hasText(contextPath) && !"/".equals(contextPath)) {
      request.setRequestPath(RequestPath.parse(contextPath + path, contextPath));
    }
    else {
      request.setRequestURI(path);
    }
    request.setQueryString(query);
    request.setMethod(method);
    this.request = request;
    this.chain = DUMMY_CHAIN;
  }

  public FilterChain getChain() {
    return this.chain;
  }

  /**
   * Indicates the URL that the user agent used for this request.
   * <p>
   *
   * @return the full URL of this request
   */
  public String getFullRequestUrl() {
    return UrlUtils.buildFullRequestUrl(this.request);
  }

  public ServerHttpExchange context() {
    return this.request;
  }

  /**
   * Obtains the web application-specific fragment of the URL.
   *
   * @return the request URI and query string, if present
   */
  public String getRequestUrl() {
    return UrlUtils.buildRequestUrl(this.request);
  }

  @Override
  public String toString() {
    if (StringUtils.isEmpty(this.request.getMethodAsString())) {
      return "filter invocation [" + getRequestUrl() + "]";
    }
    else {
      return "filter invocation [" + this.request.getMethod() + " " + getRequestUrl() + "]";
    }
  }

  static class DummyRequest extends AbstractServerHttpExchange {

    private @Nullable String requestURI;

    private @Nullable String queryString;

    private @Nullable HttpMethod method;

    private final HttpHeaders headers = HttpHeaders.forWritable();

    DummyRequest() {
      super(null, null);
    }

    @Override
    public @Nullable Object getAttribute(String attributeName) {
      return null;
    }

    void setRequestPath(RequestPath path) {
      this.requestPath = path;
      this.requestURI = path.value();
    }

    void setRequestURI(String requestURI) {
      this.requestURI = requestURI;
    }

    @Override
    public @Nullable String getRequestURI() {
      return this.requestURI;
    }

    @Override
    protected String readRequestURI() {
      return "";
    }

    void setMethod(@Nullable HttpMethod method) {
      this.method = method;
    }

    @Override
    public @Nullable HttpMethod getMethod() {
      return this.method;
    }

    @Override
    protected String readMethod() {
      return "";
    }

    @Override
    public long getContentLength() {
      return 0;
    }

    @Override
    public @Nullable String getQueryString() {
      return this.queryString;
    }

    @Override
    protected String readQueryString() {
      return "";
    }

    @Override
    protected HttpCookie[] readCookies() {
      return new HttpCookie[0];
    }

    @Override
    protected MultiValueMap<String, String> readParameters() {
      throw notSupported();
    }

    void setQueryString(@Nullable String queryString) {
      this.queryString = queryString;
    }

    @Override
    public long getRequestTimeMillis() {
      throw notSupported();
    }

    @Override
    public boolean isSecure() {
      return false;
    }

    @Override
    public String getScheme() {
      return "";
    }

    @Override
    public @Nullable String getServerName() {
      return null;
    }

    @Override
    public int getServerPort() {
      throw notSupported();
    }

    @Override
    public SocketAddress getRemoteAddress() {
      throw notSupported();
    }

    @Override
    public SocketAddress getLocalAddress() {
      throw notSupported();
    }

    void addHeader_(String name, String value) {
      this.headers.add(name, value);
    }

    @Override
    public HttpHeaders getHeaders() {
      return headers;
    }

    @Override
    protected InputStream createInputStream() throws IOException {
      throw notSupported();
    }

    @Override
    protected MultipartRequest createMultipartRequest() {
      throw notSupported();
    }

    @Override
    protected WebAsyncRequest createAsyncRequest() {
      throw notSupported();
    }

    @Override
    public @Nullable String getContentTypeAsString() {
      return "";
    }

    @Override
    public HttpHeaders createRequestHeaders() {
      return headers;
    }

    @Override
    public boolean isCommitted() {
      return false;
    }

    @Override
    public void sendRedirect(String location) throws IOException {
      throw notSupported();
    }

    @Override
    public void setStatus(int sc) {
      throw notSupported();
    }

    @Override
    public int getStatus() {
      throw notSupported();
    }

    @Override
    public void sendError(int sc) throws IOException {
      throw notSupported();
    }

    @Override
    public void sendError(int sc, @Nullable String msg) throws IOException {
      throw notSupported();
    }

    @Override
    protected OutputStream createOutputStream() throws IOException {
      throw notSupported();
    }

    private UnsupportedOperationException notSupported() {
      throw new UnsupportedOperationException("not supported");
    }

  }

}
